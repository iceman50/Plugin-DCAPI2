/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// The parts of the Protocol Analyzer that need neither Qt nor a host (plugins/ProtocolAnalyzer/src): the decoder, what it hides, text
// conversion, the paths and the file of the log, the time column, and the engine with its queue and its thread.
// Usage: analyzer_units <repository>

#include "CaptureBuilder.h"
#include "CaptureEngine.h"
#include "LogFile.h"
#include "LogPath.h"
#include "ProtocolAnalyzer.h"
#include "ProtocolDefinitions.h"
#include "TextConv.h"
#include "TimestampFormat.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <clocale>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

unsigned failures = 0, checks = 0;

void expect(bool condition, const char* message) {
	++checks;
	if(!condition) {
		++failures;
		std::cerr << "FAIL: " << message << '\n';
	}
}

std::string fieldValue(const protocol_analyzer::Result& result,
	const std::string& code)
{
	for(const auto& field : result.fields) {
		if(field.code == code) {
			return field.value;
		}
	}
	return {};
}

std::string fieldName(const protocol_analyzer::Result& result,
	const std::string& code)
{
	for(const auto& field : result.fields) {
		if(field.code == code) {
			return field.name;
		}
	}
	return {};
}

bool hasFieldName(const protocol_analyzer::Result& result,
	const std::string& code, const std::string& name)
{
	for(const auto& field : result.fields) {
		if(field.code == code && field.name == name) {
			return true;
		}
	}
	return false;
}

size_t countField(const protocol_analyzer::Result& result,
	const std::string& code)
{
	size_t count = 0;
	for(const auto& field : result.fields) {
		if(field.code == code) {
			++count;
		}
	}
	return count;
}

bool formatDetailsContains(const protocol_analyzer::Result& result,
	const std::string& text)
{
	return protocol_analyzer::formatDetails(result).find(text) !=
		std::string::npos;
}

bool containsSecret(const protocol_analyzer::Result& result,
	const std::string& secret)
{
	if(result.safeMessage.find(secret) != std::string::npos ||
		result.summary.find(secret) != std::string::npos ||
		protocol_analyzer::formatDetails(result).find(secret) != std::string::npos)
	{
		return true;
	}
	for(const auto& field : result.fields) {
		if(field.value.find(secret) != std::string::npos) {
			return true;
		}
	}
	return false;
}

bool isValidUtf8(const std::string& value) {
	for(size_t i = 0; i < value.size();) {
		const auto first = static_cast<unsigned char>(value[i]);
		if(first < 0x80U) {
			++i;
			continue;
		}
		size_t length = 0;
		if(first >= 0xc2U && first <= 0xdfU) {
			length = 2;
		} else if(first >= 0xe0U && first <= 0xefU) {
			length = 3;
		} else if(first >= 0xf0U && first <= 0xf4U) {
			length = 4;
		} else {
			return false;
		}
		if(i + length > value.size()) {
			return false;
		}
		for(size_t j = 1; j < length; ++j) {
			if((static_cast<unsigned char>(value[i + j]) & 0xc0U) != 0x80U) {
				return false;
			}
		}
		const auto second = static_cast<unsigned char>(value[i + 1]);
		if((first == 0xe0U && second < 0xa0U) ||
			(first == 0xedU && second > 0x9fU) ||
			(first == 0xf0U && second < 0x90U) ||
			(first == 0xf4U && second > 0x8fU))
		{
			return false;
		}
		i += length;
	}
	return true;
}

void decoderTests(const std::filesystem::path& repository) {
	using protocol_analyzer::AnalysisOptions;
	using protocol_analyzer::Status;
	using protocol_analyzer::analyze;
	using protocol_analyzer::analyzeBinaryPayload;

	const std::string localizedCatalog = R"XML(<?xml version="1.0"?>
<protocol-definitions version="1" default-language="en">
  <protocol id="ADC">
    <command code="XYZ" name="XML command" category="Extension"
             description="Loaded from XML." routing="I">
      <translation language="fr" name="Commande XML" category="Extension traduite"
                   description="Description traduite." />
      <field code="AA" name="XML field" description="Loaded field text.">
        <translation language="fr" name="Champ XML"
                     description="Description du champ." />
      </field>
    </command>
    <feature code="TEST" name="Test feature" description="Loaded feature text.">
      <translation language="fr" name="Fonction test"
                   description="Fonction traduite." />
    </feature>
  </protocol>
</protocol-definitions>)XML";
	const auto localizedLoad = protocol_analyzer::loadProtocolDefinitionsXml(
		localizedCatalog, "fr-CA", "localized-test.xml");
	const auto localized = analyze("ADC", "IXYZ AAbonjour");
	expect(localizedLoad.loaded && localizedLoad.commands == 1 &&
		localizedLoad.features == 1 && localizedLoad.fields == 1 &&
		localized.known && localized.name == "Commande XML" &&
		localized.category == "Extension traduite" &&
		localized.description == "Description traduite." &&
		fieldName(localized, "AA") == "Champ XML" &&
		protocol_analyzer::formatDetails(localized).find("Description du champ.") !=
			std::string::npos,
		"XML definitions add commands and select localized command and field text");
	const auto wrongRouting = analyze("ADC", "HXYZ AAbonjour");
	expect(wrongRouting.status == Status::Invalid,
		"XML command routing constraints are enforced");
	const auto localizedFeature = analyze("ADC", "ISUP ADTEST");
	expect(hasFieldName(localizedFeature, "AD", "Added feature — Fonction test"),
		"XML feature names are used by existing semantic decoders");
	const auto rejectedCatalog = protocol_analyzer::loadProtocolDefinitionsXml(
		"<!DOCTYPE x><protocol-definitions version=\"1\" />", "en", "unsafe.xml");
	expect(!rejectedCatalog.loaded && analyze("ADC", "IXYZ AAstill-loaded").known,
		"unsafe XML is rejected atomically without discarding the active catalog");

	const auto bundledPath = repository / "plugins" / "ProtocolAnalyzer" / "protocol-definitions.xml";
	const auto bundledLoad = protocol_analyzer::loadProtocolDefinitions(bundledPath, "en-US");
	expect(bundledLoad.loaded && bundledLoad.commands == 142 &&
		bundledLoad.features == 85 && bundledLoad.fields == 122,
		"bundled XML contains every current command, feature, and generic ADC field");
	const auto bundledBbs = analyze("ADC", "IBBD BDgeneral NIAnnouncements");
	expect(bundledBbs.name == "Bulletin-board descriptor" &&
		bundledBbs.description.find("BBS0") != std::string::npos,
		"bundled BBS0 metadata is loaded from XML");

	// ---- ADC HIS0 (chat history replay) -----------------------------------
	const std::string his0Cid = "ZXOJ3CT5RY4WTQ3IPOGKXGHNRTVJ7FLX3SHMZ2Q";
	const auto his0Sup = analyze("ADC", "HSUP ADBASE ADHIS0");
	expect(hasFieldName(his0Sup, "AD", "Added feature — Chat history replay") &&
		his0Sup.status == Status::Valid,
		"HIS0 is a recognized ADC feature");
	const auto his0Inf = analyze("ADC", "BINF ABCD NIalice HT1766313330");
	expect(his0Inf.status == Status::Valid &&
		fieldValue(his0Inf, "HT") == "1766313330" &&
		fieldName(his0Inf, "HT") == "History start time (hub clock, HIS0)" &&
		fieldValue(his0Inf, "HT.utc") == "2025-12-21 10:35:30 UTC",
		"HIS0 HT on a client's BINF is decoded with its UTC time");
	expect(analyze("ADC", "BINF ABCD NIalice HT12x").status == Status::Invalid &&
		analyze("ADC", "BINF ABCD NIalice HT-5").status == Status::Invalid &&
		analyze("ADC", "BINF ABCD NIalice HT").status == Status::Invalid,
		"HIS0 HT must be a decimal number of seconds");
	const auto relayedHt = analyze("ADC", "IINF NIhub HT1766313330");
	expect(relayedHt.status == Status::Warning && !relayedHt.warnings.empty(),
		"HIS0 HT outside a client's BINF is flagged because hubs strip it");
	expect(fieldValue(analyze("ADC", "BINF ABCD HT0"), "HT.utc") ==
			"1970-01-01 00:00:00 UTC" &&
		fieldValue(analyze("ADC", "BINF ABCD HT951782400"), "HT.utc") ==
			"2000-02-29 00:00:00 UTC" &&
		fieldValue(analyze("ADC", "BINF ABCD HT1709164800"), "HT.utc") ==
			"2024-02-29 00:00:00 UTC" &&
		fieldValue(analyze("ADC", "BINF ABCD HT253402300799"), "HT.utc") ==
			"9999-12-31 23:59:59 UTC",
		"HIS0 times are rendered correctly across leap days and the supported range");
	const auto beyondRange = analyze("ADC", "BINF ABCD HT253402300800");
	expect(fieldValue(beyondRange, "HT.utc").empty() &&
		beyondRange.status == Status::Warning &&
		analyze("ADC", "BINF ABCD HT99999999999999999999999").status != Status::Valid,
		"HIS0 times beyond year 9999 or beyond 64 bits are not rendered as dates");

	const auto liveStamped = analyze("ADC", "BMSG ABCD hello TS1766313330");
	expect(liveStamped.status == Status::Valid &&
		fieldValue(liveStamped, "TS.utc") == "2025-12-21 10:35:30 UTC" &&
		liveStamped.summary.find("replayed") == std::string::npos,
		"HIS0 hub time on a live chat line is decoded and not called a replay");
	const auto replayed = analyze("ADC",
		"IMSG hello\\sworld TS1766313330 NIalice ID" + his0Cid + " HI1");
	expect(replayed.status == Status::Valid &&
		fieldValue(replayed, "HI") == "1" &&
		fieldName(replayed, "NI") == "Original sender nickname" &&
		fieldName(replayed, "ID") == "Original sender CID" &&
		fieldValue(replayed, "HIS0").find("not verified") != std::string::npos &&
		replayed.summary.find("replayed chat from alice: hello world") !=
			std::string::npos,
		"HIS0 replayed IMSG lines are decoded and labelled as unverified");
	const auto replayedHubLine = analyze("ADC", "IMSG notice TS1766313330 HI1");
	expect(replayedHubLine.status == Status::Warning &&
		replayedHubLine.warnings.size() == 1,
		"HIS0 replayed hub lines may omit NI but should still name an ID");
	const auto replayedMe = analyze("ADC",
		"IMSG waves TS1766313330 NIalice ID" + his0Cid + " ME1 RT1 HI1");
	expect(replayedMe.status == Status::Valid &&
		fieldValue(replayedMe, "ME") == "1",
		"HIS0 replayed third-person and rich-text lines are accepted");
	expect(analyze("ADC", "BMSG ABCD forged HI1 TS1766313330").status ==
			Status::Warning &&
		analyze("ADC", "DMSG ABCD EFGH forged HI1 TS1766313330").status ==
			Status::Warning,
		"HIS0 HI1 on a client-originated line is flagged as a possible history forgery");
	expect(analyze("ADC", "IMSG hi HI1 ID" + his0Cid).status == Status::Warning &&
		analyze("ADC", "IMSG hi TS1766313330 HI2 ID" + his0Cid).status == Status::Invalid &&
		analyze("ADC", "IMSG hi TS1766313330 HI1 IDnotbase32").status == Status::Invalid &&
		analyze("ADC", "IMSG hi TSsoon HI1 ID" + his0Cid).status == Status::Invalid,
		"HIS0 replay lines require TS, a 1 flag and a well-formed CID");

	const auto his0End = analyze("ADC", "IHIS CT3 GP1");
	expect(his0End.known && his0End.status == Status::Valid &&
		his0End.category == "Chat" &&
		fieldValue(his0End, "CT") == "3" && fieldValue(his0End, "GP") == "1" &&
		fieldName(his0End, "CT") == "Replayed line count" &&
		his0End.summary.find("3 lines") != std::string::npos &&
		his0End.summary.find("does not reach back") != std::string::npos,
		"HIS0 IHIS end-of-replay marker is decoded");
	expect(analyze("ADC", "IHIS CT0").status == Status::Valid &&
		analyze("ADC", "IHIS CT1").summary.find("1 line") != std::string::npos &&
		analyze("ADC", "IHIS").status == Status::Invalid &&
		analyze("ADC", "IHIS CTmany").status == Status::Invalid &&
		analyze("ADC", "IHIS CT1 GP0").status == Status::Invalid &&
		analyze("ADC", "BHIS ABCD CT1").status == Status::Invalid &&
		analyze("ADC", "CHIS CT1").status == Status::Invalid,
		"HIS0 IHIS requires hub routing, a numeric CT and GP only as 1");

	// ---- NMDC 1.6: new features ------------------------------------------
	const auto nmdcNewFeatures = analyze("NMDC",
		"$Supports NATIP6 PortTest FDCX CCPM Avatar TLS|");
	expect(nmdcNewFeatures.status == Status::Valid &&
		nmdcNewFeatures.summary.find("(6 recognized)") != std::string::npos &&
		formatDetailsContains(nmdcNewFeatures, "NAT traversal over IPv6") &&
		formatDetailsContains(nmdcNewFeatures, "Direct private chat"),
		"NMDC 1.6 features NATIP6, PortTest, FDCX, CCPM and Avatar are recognized");

	// ---- NMDC $PortTest ---------------------------------------------------
	const std::string portToken = "0123456789abcdef0123456789abcdef";
	const auto portRequest = analyze("NMDC", "$PortTest 412 413 414|");
	expect(portRequest.known && portRequest.status == Status::Valid &&
		fieldValue(portRequest, "tcp") == "412" &&
		fieldValue(portRequest, "tls") == "413" &&
		fieldValue(portRequest, "udp") == "414",
		"NMDC PortTest request lists the TCP, TLS and UDP ports");
	expect(analyze("NMDC", "$PortTest 0 413 414|").status == Status::Invalid &&
		analyze("NMDC", "$PortTest 412 413 65536|").status == Status::Invalid &&
		analyze("NMDC", "$PortTest 412 413|").status == Status::Invalid &&
		analyze("NMDC", "$PortTest|").status == Status::Invalid,
		"NMDC PortTest rejects out-of-range and missing ports");
	expect(fieldValue(analyze("NMDC", "$PortTest ip 203.0.113.2|"), "address") ==
			"203.0.113.2" &&
		fieldValue(analyze("NMDC", "$PortTest 412 ok|"), "result") == "ok" &&
		fieldValue(analyze("NMDC", "$PortTest 413 fail|"), "result") == "fail" &&
		fieldValue(analyze("NMDC", "$PortTest 414 udp " + portToken + "|"), "token") ==
			portToken &&
		fieldValue(analyze("NMDC", "$PortTest busy|"), "result") == "busy" &&
		analyze("NMDC", "$PortTest 412 maybe|").status == Status::Invalid,
		"NMDC PortTest hub answers are decoded");
	const auto portDatagram = analyze("UDP", "$PortTest " + portToken + "|");
	expect(portDatagram.family == "NMDC" && portDatagram.known &&
		fieldValue(portDatagram, "token") == portToken &&
		analyze("NMDC", "$PortTest " + portToken.substr(1) + "|").status ==
			Status::Invalid,
		"NMDC PortTest UDP probe is recognized with its 32-digit token");

	// ---- NMDC $FDCX family ------------------------------------------------
	const std::string fdcxAddress =
		"fdcx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq98qp4q";
	const std::string fdcxKeyprint =
		"SHA256/AJVNTMKKORJ3OSENVIGGVS6CLCYVA32SYRA4PRDFI5GBUVSDST7Q";
	const auto fdcxClient = analyze("NMDC",
		"$FDCX " + fdcxAddress + " " + fdcxKeyprint + "|");
	expect(fdcxClient.known && fdcxClient.status == Status::Valid &&
		fieldValue(fdcxClient, "address") == fdcxAddress &&
		fieldValue(fdcxClient, "keyprint") == fdcxKeyprint,
		"NMDC FDCX client announcement decodes address and keyprint");
	expect(fieldValue(analyze("NMDC", "$FDCX |"), "address") == "(removed)" &&
		analyze("NMDC", "$FDCX |").status == Status::Valid,
		"NMDC FDCX without an address removes it");
	const auto fdcxHub = analyze("NMDC",
		"$FDCX peter " + fdcxAddress + " " + fdcxKeyprint + "|");
	expect(fdcxHub.status == Status::Valid &&
		fieldValue(fdcxHub, "nick") == "peter" &&
		fieldValue(fdcxHub, "address") == fdcxAddress &&
		analyze("NMDC", "$FDCX peter|").status == Status::Valid &&
		fieldValue(analyze("NMDC", "$FDCX peter|"), "address") == "(removed)",
		"NMDC FDCX hub forwarding names the sender");
	const auto fdcxList = analyze("NMDC",
		"$FDCX peter " + fdcxAddress + " " + fdcxKeyprint + "$$john " + fdcxAddress +
		" SHA256/S3MWGLZWGVSMYMBSKIKATTZCVBJPEAZO5QEZ5VMWPQGQADHMMB5A$$|");
	expect(fdcxList.status == Status::Valid &&
		fdcxList.summary.find("2 users") != std::string::npos &&
		countField(fdcxList, "nick") == 2,
		"NMDC FDCX login list decodes every $$-terminated entry");
	expect(analyze("NMDC", "$FDCX " + fdcxAddress + "|").status == Status::Valid,
		"NMDC FDCX client-to-client address needs no keyprint");
	const auto fdcxRelay = analyze("NMDC", "$FDCX " + fdcxAddress + " QUJD REVG|");
	expect(fdcxRelay.status == Status::Valid &&
		fieldValue(fdcxRelay, "certificate") == "<4 base64 characters>",
		"NMDC FDCX relay form shows certificate and signature sizes only");
	std::string alteredAddress = fdcxAddress;
	alteredAddress[10] = 'p';
	expect(analyze("NMDC", "$FDCX " + alteredAddress + " " + fdcxKeyprint + "|").status ==
			Status::Invalid &&
		analyze("NMDC", "$FDCX FDCX1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ98QP4Q " +
			fdcxKeyprint + "|").status == Status::Invalid &&
		analyze("NMDC", "$FDCX " + fdcxAddress + " SHA256/short|").status ==
			Status::Invalid &&
		analyze("NMDC", "$FDCX peter " + fdcxAddress + "|").status == Status::Invalid &&
		analyze("NMDC", "$FDCX fdcx1" + std::string(90, 'q') + "|").status == Status::Invalid,
		"NMDC FDCX rejects bad checksums, case, keyprints and over-long addresses");
	const auto fdcxHubAddress = analyze("NMDC", "$FDCXH " + fdcxAddress + " 5|");
	expect(fdcxHubAddress.status == Status::Valid &&
		fieldValue(fdcxHubAddress, "tip") == "5" &&
		fieldValue(analyze("NMDC", "$FDCXH |"), "address") == "(removed)" &&
		analyze("NMDC", "$FDCXH " + fdcxAddress + " lots|").status == Status::Invalid &&
		analyze("NMDC", "$FDCXH " + fdcxAddress + "|").status == Status::Invalid,
		"NMDC FDCXH decodes the hub address and the smallest tip");
	const std::string txid(64, 'a');
	expect(analyze("NMDC", "$FDCXT " + txid + "|").status == Status::Valid &&
		analyze("NMDC", "$FDCXT " + std::string(64, 'A') + "|").status == Status::Invalid &&
		analyze("NMDC", "$FDCXT " + txid.substr(1) + "|").status == Status::Invalid,
		"NMDC FDCXT requires a 64-digit lower-case transaction id");
	expect(fieldValue(analyze("NMDC", "$FDCXR peter " + portToken + "|"), "nick") == "peter" &&
		fieldValue(analyze("NMDC", "$FDCXR " + portToken + "|"), "token") == portToken &&
		analyze("NMDC", "$FDCXR|").status == Status::Valid &&
		analyze("NMDC", "$FDCXR peter nothex|").status == Status::Invalid,
		"NMDC FDCXR relay token forms are decoded");

	// ---- NMDC CCPM --------------------------------------------------------
	const auto ccpmRequest = analyze("NMDC", "$ConnectToMe john 192.168.1.3:412PS|");
	expect(ccpmRequest.status == Status::Valid &&
		fieldValue(ccpmRequest, "CCPM") == "Requested" &&
		fieldValue(ccpmRequest, "TLS") == "Requested" &&
		ccpmRequest.summary.find("Private-chat channel request") == 0,
		"NMDC CCPM channel request is recognized in $ConnectToMe");
	expect(analyze("NMDC", "$ConnectToMe john 192.168.1.3:412PS peter|").status ==
			Status::Valid &&
		fieldValue(analyze("NMDC", "$ConnectToMe john 192.168.1.3:412PS peter|"),
			"peer") == "peter" &&
		analyze("NMDC", "$ConnectToMe peter 192.168.1.4:413NPS john|").status ==
			Status::Valid &&
		analyze("NMDC", "$ConnectToMe john 192.168.1.3:412RPS|").status ==
			Status::Valid &&
		analyze("NMDC", "$ConnectToMe peter 192.168.1.4:413RPS john|").status ==
			Status::Valid,
		"NMDC CCPM request forms with hub-added sender and NAT roles are accepted");
	expect(analyze("NMDC", "$ConnectToMe john 192.168.1.3:412P|").status ==
			Status::Invalid &&
		analyze("NMDC", "$ConnectToMe john 192.168.1.3:412SP|").status ==
			Status::Invalid &&
		analyze("NMDC", "$ConnectToMe john 192.168.1.3:412 peter|").status ==
			Status::Invalid,
		"NMDC CCPM requests have no form without S and a stray nickname is rejected");
	const auto ccpmReverse = analyze("NMDC", "$RevConnectToMe peter john P|");
	expect(ccpmReverse.status == Status::Valid &&
		fieldValue(ccpmReverse, "CCPM") == "Requested" &&
		analyze("NMDC", "$RevConnectToMe peter john Q|").status == Status::Warning,
		"NMDC CCPM reverse connect request carries the P word");
	const auto ccpmDirection = analyze("NMDC", "$Direction PM 5678|");
	expect(ccpmDirection.status == Status::Valid &&
		fieldValue(ccpmDirection, "channel").find("CCPM") != std::string::npos &&
		analyze("NMDC", "$Direction Sideways 5|").status == Status::Warning &&
		analyze("NMDC", "$Direction Download 70000|").status == Status::Invalid,
		"NMDC $Direction PM opens a private-chat channel and validates the tie-break");
	expect(fieldValue(analyze("NMDC", "$CCPM john off|"), "reason") == "off" &&
		analyze("NMDC", "$CCPM john unreachable|").status == Status::Valid &&
		analyze("NMDC", "$CCPM john denied|").status == Status::Valid &&
		analyze("NMDC", "$CCPM john maybe|").status == Status::Invalid &&
		analyze("NMDC", "$CCPM|").status == Status::Invalid,
		"NMDC $CCPM refusals are decoded");
	const auto channelMessage = analyze("NMDC",
		"$MSG Hello john&#44; cost&#36;5&#124;ok|");
	expect(channelMessage.known &&
		fieldValue(channelMessage, "text") == "Hello john&#44; cost$5|ok",
		"NMDC channel $MSG text decodes the standard escapes");
	const std::string channelTth = "ZXOJ3CT5RY4WTQ3IPOGKXGHNRTVJ7FLX3SHMZ2Q";
	const auto channelFile = analyze("NMDC",
		"$FILE " + channelTth + " 34567 my picture.jpg|");
	expect(channelFile.status == Status::Valid &&
		fieldValue(channelFile, "size") == "34567" &&
		fieldValue(channelFile, "name") == "my picture.jpg" &&
		analyze("NMDC", "$FILE TTHROOT 34567 picture.jpg|").status == Status::Invalid &&
		analyze("NMDC", "$FILE " + channelTth + " 20000000 big.bin|").status ==
			Status::Warning &&
		analyze("NMDC", "$FILE " + channelTth + " size.bin|").status == Status::Invalid,
		"NMDC channel file offers validate the TTH and the 10 MiB limit");
	expect(analyze("NMDC", "$FILEGET " + channelTth + "|").status == Status::Valid &&
		analyze("NMDC", "$FILENO " + channelTth + " gone|").status == Status::Valid &&
		analyze("NMDC", "$FILENO " + channelTth + " toobig|").status == Status::Valid &&
		analyze("NMDC", "$FILENO " + channelTth + " later|").status == Status::Invalid,
		"NMDC channel file requests and refusals are decoded");
	const auto fileData = analyze("NMDC",
		"$FILEDATA " + channelTth + " 0 34567|");
	expect(fileData.known && fileData.status == Status::Warning &&
		fieldValue(fileData, "length") == "34567" &&
		analyze("NMDC", "$FILEDATA " + channelTth + " 0 65537|").status ==
			Status::Invalid &&
		analyze("NMDC", "$FILEDATA " + channelTth + " 0 0|").status == Status::Invalid &&
		analyze("NMDC", "$FILEDATA " + channelTth + " 0|").status == Status::Invalid,
		"NMDC $FILEDATA header is decoded and its binary body is never decoded");
	const auto closeTransfer = analyze("NMDC", "$Close transfer|");
	expect(closeTransfer.name == "Private-chat channel close request" &&
		analyze("NMDC", "$Close alice|").name == "Silent kick request",
		"NMDC $Close transfer is told apart from a kick");

	// ---- NMDC NATIP6 ------------------------------------------------------
	const auto addressProof = analyze("NMDC",
		"$ConnectToMe peter [2001:db8::1]:411 " + portToken + "|");
	expect(addressProof.status == Status::Valid &&
		fieldValue(addressProof, "token") == portToken &&
		fieldValue(addressProof, "endpoint") == "[2001:db8::1]:411" &&
		fieldValue(addressProof, "peer").empty() &&
		addressProof.summary.find("NATIP6 address proof") == 0,
		"NMDC NATIP6 hub address-proof request carries a token, not a nickname");
	expect(fieldValue(analyze("NMDC", "$MyNick " + portToken + "|"), "token") ==
			portToken &&
		fieldValue(analyze("NMDC", "$MyNick alice|"), "nick") == "alice" &&
		analyze("NMDC", "$MyNick|").status == Status::Invalid,
		"NMDC $MyNick distinguishes the NATIP6 token from a nickname");
	expect(analyze("NMDC", "$ConnectToMe john [2001:db8::2]:412NS peter|").status ==
			Status::Valid &&
		analyze("NMDC", "$ConnectToMe peter [2001:db8::3]:413RS john|").status ==
			Status::Valid &&
		analyze("NMDC", "$ConnectToMe peter 192.168.1.4:413RS|").status ==
			Status::Valid &&
		analyze("NMDC", "$ConnectToMe peter 2001:db8::1:411 " + portToken + "|").status ==
			Status::Invalid &&
		analyze("NMDC", "$ConnectToMe peter [2001:db8::1:411 " + portToken + "|").status ==
			Status::Invalid,
		"NMDC NATIP6 forwarded forms are accepted and unbracketed IPv6 is rejected");

	// ---- NMDC Avatar ------------------------------------------------------
	const auto avatarClient = analyze("NMDC", "$Avatar " + channelTth + "|");
	expect(avatarClient.known && avatarClient.status == Status::Valid &&
		fieldValue(avatarClient, "TTH") == channelTth &&
		fieldValue(analyze("NMDC", "$Avatar |"), "avatar") == "(removed)" &&
		analyze("NMDC", "$Avatar notahash|").status == Status::Invalid,
		"NMDC Avatar client announcement carries a 39-character TTH or nothing");
	const auto avatarList = analyze("NMDC",
		"$Avatar peter " + channelTth + "$$john 2SZHDJ6LV5YRUMH4UUTLGNLNKAMJMCYSWOUH6EI$$|");
	expect(avatarList.status == Status::Valid &&
		avatarList.summary.find("2 users") != std::string::npos &&
		countField(avatarList, "nick") == 2 &&
		fieldValue(analyze("NMDC", "$Avatar peter$$|"), "TTH") == "(removed)" &&
		analyze("NMDC", "$Avatar peter bad$$|").status == Status::Invalid,
		"NMDC Avatar hub entries end in $$ and a bare nick removes the avatar");
	const auto avatarHub = analyze("NMDC", "$Avatar https://www.example.com/images/myicon.png|");
	expect(avatarHub.status == Status::Valid &&
		fieldValue(avatarHub, "url") == "https://www.example.com/images/myicon.png" &&
		analyze("NMDC", "$Avatar ftp://example.com/a.png|").status == Status::Invalid,
		"NMDC Avatar hub address is a bare http(s) URL");

	const auto binf = analyze("ADC",
		"BINF ABCD NIalice DEFriendly\\suser SS1073741824 SF42000 SL3");
	expect(binf.command == "BINF" && binf.action == "INF",
		"ADC routing prefix and action are decoded independently");
	expect(binf.routing == "Broadcast" && binf.category == "Identity",
		"BINF routing and category are classified");
	expect(fieldValue(binf, "NI") == "alice" &&
		fieldValue(binf, "DE") == "Friendly user",
		"ADC named fields and escaping are decoded");
	expect(binf.summary.find("1.00 GiB") != std::string::npos &&
		binf.summary.find("42000 files") != std::string::npos,
		"BINF summary formats share metadata");

	const auto iinf = analyze("ADC", "IINF CT32 NIExample\\sHub");
	expect(iinf.command == "IINF" && iinf.routing == "From hub",
		"IINF is recognized as hub-originated information");
	expect(fieldValue(iinf, "CT") == "32 (Hub)" &&
		fieldValue(iinf, "CT.hub") == "Set" &&
		iinf.summary.find("type 32 (Hub)") != std::string::npos,
		"ADC INF identifies the hub client type");
	const auto adcClientTypes = analyze("ADC", "BINF ABCD CT127 NIservice");
	expect(adcClientTypes.status == Status::Valid &&
		fieldValue(adcClientTypes, "CT") ==
			"127 (Bot, Registered user, Operator, Super user, Hub owner, Hub, Hidden)" &&
		fieldValue(adcClientTypes, "CT.bot") == "Set" &&
		fieldValue(adcClientTypes, "CT.registered") == "Set" &&
		fieldValue(adcClientTypes, "CT.operator") == "Set" &&
		fieldValue(adcClientTypes, "CT.super") == "Set" &&
		fieldValue(adcClientTypes, "CT.owner") == "Set" &&
		fieldValue(adcClientTypes, "CT.hub") == "Set" &&
		fieldValue(adcClientTypes, "CT.hidden") == "Set",
		"ADC INF decodes every documented additive client-type flag");
	const auto ordinaryAdcClient = analyze("ADC", "BINF ABCD CT0 NIuser");
	expect(ordinaryAdcClient.status == Status::Valid &&
		fieldValue(ordinaryAdcClient, "CT") == "0 (No client-type flags)",
		"ADC INF accepts an ordinary client with no type flags");
	const auto futureAdcClientType = analyze("ADC", "BINF ABCD CT128 NIuser");
	const auto malformedAdcClientType = analyze("ADC", "BINF ABCD CTbot NIuser");
	expect(futureAdcClientType.status == Status::Warning &&
		fieldValue(futureAdcClientType, "CT.unknown") == "128" &&
		malformedAdcClientType.status == Status::Invalid,
		"ADC INF preserves unknown client-type bits and rejects malformed CT values");
	const auto csup = analyze("ADC", "CSUP ADBASE ADTIGR");
	expect(csup.command == "CSUP" && csup.routing == "Client-to-client TCP" &&
		csup.fields.size() == 2,
		"CSUP feature negotiation is decoded");
	expect(fieldName(csup, "AD").find("ADC base protocol") != std::string::npos,
		"ADC SUP feature codes are identified by extension name");
	const auto rtf0Support = analyze("ADC", "ISUP ADRTF0");
	expect(rtf0Support.status == Status::Valid &&
		fieldValue(rtf0Support, "AD") == "RTF0" &&
		fieldName(rtf0Support, "AD").find("Rich-text chat messages") !=
			std::string::npos,
		"ADC SUP detects the RTF0 rich-text chat extension");
	const auto bbs0Support = analyze("ADC", "ISUP ADBASE ADTIGR ADBBS0");
	expect(bbs0Support.status == Status::Valid &&
		fieldValue(bbs0Support, "AD") == "BASE" &&
		protocol_analyzer::formatDetails(bbs0Support).find("Bulletin boards") !=
			std::string::npos,
		"ADC SUP detects the BBS0 bulletin-board extension");
	const auto hsup = analyze("ADC", "HSUP ADBASE RMZLIF");
	expect(hsup.command == "HSUP" && hsup.routing == "To hub",
		"HSUP routing is decoded");
	const auto outgoingKeepAlive = analyze("ADC", "\n");
	expect(outgoingKeepAlive.command == "KEEPALIVE" &&
		outgoingKeepAlive.category == "Control" &&
		outgoingKeepAlive.status == Status::Valid &&
		outgoingKeepAlive.warnings.empty() &&
		outgoingKeepAlive.safeMessage == "\\n",
		"ADC line-feed keep-alive is valid and visibly classified");
	const auto incomingKeepAlive = analyze("ADC", "");
	expect(incomingKeepAlive.command == "KEEPALIVE" &&
		incomingKeepAlive.status == Status::Valid,
		"delimiter-stripped incoming ADC keep-alive is valid");
	const auto invalidCarriageReturn = analyze("ADC", "\r");
	expect(invalidCarriageReturn.status == Status::Invalid,
		"non-ADC carriage-return frame remains invalid");
	const auto ctm = analyze("ADC", "DCTM ABCD EFGH ADC/1.0 1511 token");
	expect(ctm.status == Status::Valid && fieldValue(ctm, "port") == "1511",
		"DCTM header and positional parameters are decoded");
	const auto extendedCtm = analyze("ADC",
		"DCTM ABCD EFGH ADC/1.0 1511 token PRvendor");
	expect(fieldValue(extendedCtm, "PR") == "vendor" &&
		extendedCtm.status == Status::Valid,
		"ADC CTM accepts and preserves trailing named extension fields");
	const auto extendedRcm = analyze("ADC",
		"CRCM ADC/1.0 token XXvendor");
	expect(fieldValue(extendedRcm, "XX") == "vendor" &&
		extendedRcm.status == Status::Valid,
		"ADC RCM accepts and preserves trailing named extension fields");
	const auto adcExtensions = analyze("ADC",
		"BINF ABCD SUTCP4,NAT0,ASCH,SUD1,ADC0,ADCS,RTF0");
	expect(fieldValue(adcExtensions, "SU").find("NAT traversal revision 0") !=
			std::string::npos &&
		fieldValue(adcExtensions, "SU").find(
			"Legacy ADC-over-TLS capability (ADCS/0.10)") != std::string::npos &&
		fieldValue(adcExtensions, "SU").find("Advanced search") !=
			std::string::npos &&
		fieldValue(adcExtensions, "SU").find("Rich-text chat messages") !=
			std::string::npos,
		"ADC INF support lists use protocol meanings rather than vendor attribution");
	const auto richTextMessage = analyze("ADC",
		"BMSG ABCD ![a\\scat](https://example.org/cat.png) RT1");
	expect(richTextMessage.status == Status::Valid &&
		fieldValue(richTextMessage, "text") ==
			"![a cat](https://example.org/cat.png)" &&
		fieldValue(richTextMessage, "RT") == "1" &&
		hasFieldName(richTextMessage, "RT", "Rich-text formatting (RTF0)") &&
		richTextMessage.summary.find("rich-text chat") != std::string::npos,
		"ADC RTF0 RT1 messages are identified as rich-text chat");
	const auto rtf0FeatureCast = analyze("ADC",
		"FMSG ABCD +RTF0 Hello RT1");
	expect(rtf0FeatureCast.status == Status::Valid &&
		rtf0FeatureCast.routing == "Feature broadcast" &&
		fieldName(rtf0FeatureCast, "+").find("Rich-text chat messages") !=
			std::string::npos &&
		hasFieldName(rtf0FeatureCast, "RT", "Rich-text formatting (RTF0)"),
		"ADC RTF0 feature-broadcast messages decode their route and RT flag");
	const auto airDcPassiveSearch = analyze("ADC",
		"FSCH ABCD +TCP4-NAT0 TO4172403789 ANdvdrip");
	expect(airDcPassiveSearch.status == Status::Valid &&
		airDcPassiveSearch.routing == "Feature broadcast" &&
		fieldValue(airDcPassiveSearch, "+") == "TCP4" &&
		fieldName(airDcPassiveSearch, "+").find("Incoming TCP connections") !=
			std::string::npos &&
		fieldValue(airDcPassiveSearch, "-") == "NAT0" &&
		fieldName(airDcPassiveSearch, "-").find("NAT traversal") !=
			std::string::npos &&
		fieldValue(airDcPassiveSearch, "AN") == "dvdrip" &&
		fieldValue(airDcPassiveSearch, "TO") == "4172403789",
		"ADC feature searches decode compound required and excluded selectors");
	const auto malformedFeatureSearch = analyze("ADC",
		"FSCH ABCD +TCP4-NAT ANubuntu");
	expect(malformedFeatureSearch.status == Status::Invalid &&
		fieldValue(malformedFeatureSearch, "AN") == "ubuntu",
		"ADC feature searches reject malformed selectors without consuming parameters");
	const auto disabledRichTextFlag = analyze("ADC", "BMSG ABCD Plain RT0");
	expect(disabledRichTextFlag.status == Status::Valid &&
		disabledRichTextFlag.summary.find("rich-text") == std::string::npos,
		"ADC RTF0 RT0 does not classify a message as rich text");

	const std::string bbsTth(39, 'A');
	const std::string bbsCid(39, 'B');
	const auto bbsBoard = analyze("ADC",
		"IBBD BDgeneral NIGeneral\\sdiscussion "
		"DEAnything\\sabout\\sthis\\shub PE15 MS262144 "
		"TS1786439662 OT1767225600 NP311");
	expect(bbsBoard.known && bbsBoard.status == Status::Valid &&
		bbsBoard.category == "Bulletin board" &&
		hasFieldName(bbsBoard, "BD", "Board name") &&
		fieldValue(bbsBoard, "PE").find("Subscribe") != std::string::npos &&
		fieldValue(bbsBoard, "PE.subscribe") == "Set" &&
		fieldValue(bbsBoard, "PE.thread") == "Set" &&
		fieldValue(bbsBoard, "PE.reply") == "Set" &&
		fieldValue(bbsBoard, "PE.withdraw-own") == "Set" &&
		fieldValue(bbsBoard, "PE.withdraw-any").empty() &&
		bbsBoard.summary.find("general: General discussion") != std::string::npos,
		"BBS0 board descriptors decode metadata and every permission bit");

	const auto bbsSubscribe = analyze("ADC",
		"HBBL BDgeneral TS1786436000");
	const auto bbsSingle = analyze("ADC",
		"HBBL BDgeneral TR" + bbsTth);
	const auto bbsCancel = analyze("ADC", "HBBL BDgeneral RM1");
	expect(bbsSubscribe.status == Status::Valid &&
		bbsSingle.status == Status::Valid &&
		bbsCancel.status == Status::Valid &&
		hasFieldName(bbsSubscribe, "TS", "Resume timestamp") &&
		hasFieldName(bbsSingle, "TR", "Requested post TTH") &&
		hasFieldName(bbsCancel, "RM", "Cancel subscription") &&
		bbsSubscribe.summary.find("subscribe to board general") !=
			std::string::npos &&
		bbsSingle.summary.find("request bulletin entry") != std::string::npos &&
		bbsCancel.summary.find("cancel subscription") != std::string::npos,
		"BBS0 BBL distinguishes subscriptions, single-entry requests, and cancellation");

	const auto bbsEntry = analyze("ADC",
		"IBBL TR" + bbsTth + " SI412 BDgeneral ID" + bbsCid +
		" NIjanvidar TH" + bbsTth +
		" SJHub\\supgrade\\son\\sSaturday TS1786439662");
	const auto bbsTombstone = analyze("ADC",
		"IBBL TR" + bbsTth + " BDgeneral TS1786443100 RM1");
	expect(bbsEntry.status == Status::Valid &&
		bbsTombstone.status == Status::Valid &&
		hasFieldName(bbsEntry, "ID", "Submitting session CID") &&
		hasFieldName(bbsEntry, "SJ", "Subject (unverified index hint)") &&
		bbsEntry.summary.find("Hub upgrade on Saturday") != std::string::npos &&
		hasFieldName(bbsTombstone, "RM", "Post withdrawn") &&
		bbsTombstone.summary.find("withdrawn bulletin") != std::string::npos,
		"BBS0 index entries and minimal tombstones use their distinct field shapes");

	const auto bbsSubmit = analyze("ADC",
		"HBBP TR" + bbsTth +
		" SI412 BDgeneral SJHub\\supgrade\\son\\sSaturday");
	const auto bbsWithdraw = analyze("ADC",
		"HBBP TR" + bbsTth + " BDgeneral RM1");
	expect(bbsSubmit.status == Status::Valid &&
		bbsWithdraw.status == Status::Valid &&
		hasFieldName(bbsSubmit, "SI", "Declared post document size") &&
		hasFieldName(bbsWithdraw, "RM", "Withdraw post") &&
		bbsSubmit.summary.find("submit bulletin to general") != std::string::npos &&
		bbsWithdraw.summary.find("withdraw bulletin") != std::string::npos,
		"BBS0 BBP decodes submission and withdrawal operations");

	const auto bbsDocument = analyze("ADC",
		"IBB0 ID" + bbsCid +
		" SJHub\\supgrade\\son\\sSaturday DA1786439650 RT1\n"
		"The hub will be **offline** on Saturday.");
	expect(bbsDocument.status == Status::Valid &&
		bbsDocument.name == "Bulletin-board post document" &&
		hasFieldName(bbsDocument, "ID", "Claimed author CID") &&
		hasFieldName(bbsDocument, "RT", "Post body format (RTF0)") &&
		hasFieldName(bbsDocument, "body", "Post body (RTF0 markdown subset)") &&
		fieldValue(bbsDocument, "body") ==
			"The hub will be **offline** on Saturday." &&
		fieldValue(bbsDocument, "bodyBytes") == "40" &&
		bbsDocument.summary.find("RTF0 body") != std::string::npos,
		"BBS0 post documents separate and decode the canonical header and raw body");

	const auto bbsBadBoard = analyze("ADC",
		"IBBD BD../general PE1 MS1024 TS0 OT0");
	const auto bbsBadRoute = analyze("ADC",
		"HBBD BDgeneral PE1 MS1024 TS0 OT0");
	const auto bbsConflictingRequest = analyze("ADC",
		"HBBL BDgeneral TS1 TR" + bbsTth);
	const auto bbsIncompleteEntry = analyze("ADC",
		"IBBL TR" + bbsTth + " BDgeneral ID" + bbsCid +
		" TH" + bbsTth + " TS1");
	const auto bbsIncompleteSubmit = analyze("ADC",
		"HBBP TRshort BDgeneral");
	expect(bbsBadBoard.status == Status::Invalid &&
		bbsBadRoute.status == Status::Invalid &&
		bbsConflictingRequest.status == Status::Invalid &&
		bbsIncompleteEntry.status == Status::Invalid &&
		bbsIncompleteSubmit.status == Status::Invalid,
		"BBS0 rejects invalid board names, routes, request modes, hashes, and required fields");

	const auto bbsNonCanonicalOrder = analyze("ADC",
		"IBB0 SJSubject ID" + bbsCid + "\nbody");
	const auto bbsRepeatedDocumentField = analyze("ADC",
		"IBB0 ID" + bbsCid + " SJSubject SJAgain\nbody");
	const auto bbsNewlineSubject = analyze("ADC",
		"IBB0 ID" + bbsCid + " SJbad\\nsubject\nbody");
	const auto bbsCrHeader = analyze("ADC",
		"IBB0 ID" + bbsCid + " SJSubject\r\nbody");
	const auto bbsMissingHeaderLf = analyze("ADC",
		"IBB0 ID" + bbsCid + " SJSubject");
	expect(bbsNonCanonicalOrder.status == Status::Invalid &&
		bbsRepeatedDocumentField.status == Status::Invalid &&
		bbsNewlineSubject.status == Status::Invalid &&
		bbsCrHeader.status == Status::Invalid &&
		bbsMissingHeaderLf.status == Status::Invalid,
		"BBS0 post headers enforce canonical order, uniqueness, subject, and LF rules");

	const auto bbsReservedFormat = analyze("ADC",
		"IBB0 ID" + bbsCid + " SJSubject RT2\nplain body");
	const auto bbsDiscardedHubFields = analyze("ADC",
		"HBBP TR" + bbsTth + " SI42 BDgeneral ID" + bbsCid +
		" TH" + bbsTth + " TS1");
	expect(bbsReservedFormat.status == Status::Warning &&
		hasFieldName(bbsReservedFormat, "body", "Post body (plain text)") &&
		bbsDiscardedHubFields.status == Status::Warning &&
		hasFieldName(bbsDiscardedHubFields, "ID",
			"Client-supplied CID (discarded by hub)"),
		"BBS0 preserves reserved body formats and identifies BBP fields discarded by hubs");

	const auto bbsStatus = analyze("ADC",
		"ISTA 176 No\\ssuch\\spost FCBBL TR" + bbsTth);
	const auto bbsPermissionStatus = analyze("ADC",
		"ISTA 125 Permission\\sdenied FCBBP TR" + bbsTth);
	const auto bbsBadSeverity = analyze("ADC",
		"ISTA 276 No\\ssuch\\spost FCBBL TR" + bbsTth);
	expect(bbsStatus.status == Status::Valid &&
		fieldValue(bbsStatus, "severity") == "Recoverable error" &&
		fieldValue(bbsStatus, "meaning") ==
			"No index entry for requested post" &&
		hasFieldName(bbsStatus, "TR", "Related post TTH") &&
		fieldValue(bbsPermissionStatus, "meaning") ==
			"Permission denied for bulletin-board operation" &&
		bbsBadSeverity.status == Status::Invalid,
		"BBS0 refusal codes decode their meaning and require severity 1");
	const auto hubInfFields = analyze("ADC",
		"IINF MS1024 MR1 MO2 MU3 XU6 FOadc://backup.example UP3600");
	expect(hasFieldName(hubInfFields, "MS", "Minimum share") &&
		hasFieldName(hubInfFields, "MR", "Minimum registered hubs") &&
		hasFieldName(hubInfFields, "FO", "Failover hub addresses") &&
		hasFieldName(hubInfFields, "UP", "Hub uptime"),
		"ADC PING INF field codes use their INF-specific meanings");
	const auto adcResultFields = analyze("ADC",
		"DRES ABCD EFGH FNfile.txt SI42 SL2 FI4 FO3 DM1700000000");
	expect(hasFieldName(adcResultFields, "SL", "Slots currently available") &&
		hasFieldName(adcResultFields, "FI", "Recursive file count") &&
		hasFieldName(adcResultFields, "FO", "Recursive folder count") &&
		hasFieldName(adcResultFields, "DM", "Modified time"),
		"ADC RES fields include standard and deployed command-specific meanings");
	const auto adcListGet = analyze("ADC",
		"CGET list /Shared/ 0 -1 RE1 TL1 IDABCD DB42");
	expect(adcListGet.status == Status::Valid &&
		hasFieldName(adcListGet, "RE", "Recursive file-list request") &&
		hasFieldName(adcListGet, "TL", "TTH list requested") &&
		hasFieldName(adcListGet, "ID", "Requester SID") &&
		hasFieldName(adcListGet, "DB", "Downloaded and verified bytes"),
		"ADC list GET resolves and validates its request fields");
	const auto adcFileGet = analyze("ADC",
		"CGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 666 333 ZL1");
	expect(adcFileGet.status == Status::Valid &&
		hasFieldName(adcFileGet, "ZL", "Compressed transfer requested"),
		"ADC file GET accepts concrete nonnegative ranges");
	const auto adcListSend = analyze("ADC",
		"CSND list /Shared/ 0 42 TL1");
	expect(adcListSend.status == Status::Valid &&
		hasFieldName(adcListSend, "TL", "TTH list included"),
		"ADC SND TL reports that a TTH list is included");
	const auto bloomGet = analyze("ADC",
		"IGET blom / 0 92408 BK8 BH24");
	expect(bloomGet.status == Status::Valid &&
		bloomGet.command == "IGET" &&
		bloomGet.name == "Bloom filter request" &&
		hasFieldName(bloomGet, "BK", "Bloom sub-hash count (k)") &&
		hasFieldName(bloomGet, "BH", "Bloom sub-hash width (h, bits)") &&
		fieldValue(bloomGet, "m") == "739264" &&
		!bloomGet.binaryPayloadFollows &&
		bloomGet.binaryPayloadType == "blom",
		"ADC BLOM IGET request decodes k, h, and the derived filter bit size");
	const auto bloomSend = analyze("ADC",
		"HSND blom / 0 92408 BK8\n");
	expect(bloomSend.status == Status::Valid &&
		bloomSend.command == "HSND" &&
		bloomSend.name == "Bloom filter response" &&
		hasFieldName(bloomSend, "BK", "Bloom sub-hash count (k, echoed)") &&
		bloomSend.binaryPayloadFollows &&
		bloomSend.expectedBinaryPayloadBytes == 92408 &&
		bloomSend.binaryPayloadType == "blom" &&
		bloomSend.summary.find("binary bytes follow") != std::string::npos,
		"ADC BLOM HSND exposes the exact following opaque-payload byte count");
	const auto emptyBloomSend = analyze("ADC", "HSND blom / 0 0 BK8");
	expect(emptyBloomSend.status == Status::Valid &&
		!emptyBloomSend.binaryPayloadFollows &&
		emptyBloomSend.expectedBinaryPayloadBytes == 0,
		"zero-length BLOM responses do not announce a following payload");
	const auto wrongBloomRoutes = analyze("ADC",
		"HGET blom / 0 92408 BK8 BH24");
	const auto wrongBloomResponseRoute = analyze("ADC",
		"ISND blom / 0 92408 BK8");
	const auto wrongBloomCase = analyze("ADC",
		"HSND BLOM / 0 92408 BK8");
	expect(wrongBloomRoutes.status == Status::Invalid &&
		wrongBloomResponseRoute.status == Status::Invalid &&
		wrongBloomCase.status == Status::Invalid &&
		wrongBloomCase.binaryPayloadFollows,
		"BLOM enforces IGET/HSND routing and the exact lowercase transfer type");
	const auto malformedBloomShape = analyze("ADC",
		"IGET blom wrong 1 92409 BK8 BH24");
	const auto missingBloomParameters = analyze("ADC",
		"IGET blom / 0 92408");
	const auto invalidBloomK = analyze("ADC",
		"IGET blom / 0 92408 BK9 BH24");
	const auto invalidBloomH = analyze("ADC",
		"IGET blom / 0 92408 BK8 BH65");
	const auto invalidBloomM = analyze("ADC",
		"IGET blom / 0 16 BK1 BH7");
	const auto repeatedBloomField = analyze("ADC",
		"IGET blom / 0 92408 BK8 BK8 BH24");
	expect(malformedBloomShape.status == Status::Invalid &&
		missingBloomParameters.status == Status::Invalid &&
		invalidBloomK.status == Status::Invalid &&
		invalidBloomH.status == Status::Invalid &&
		invalidBloomM.status == Status::Invalid &&
		repeatedBloomField.status == Status::Invalid,
		"BLOM validates namespace, start, m, k, h, and unique request fields");
	const auto bloomPayload = analyzeBinaryPayload("ADC", "blom", 92408, 92408);
	expect(bloomPayload.binaryPayload &&
		!bloomPayload.binaryPayloadFollows &&
		bloomPayload.observedBinaryPayloadBytes == 92408 &&
		bloomPayload.expectedBinaryPayloadBytes == 92408 &&
		bloomPayload.safeMessage ==
			"<92408-byte BLOM payload omitted>" &&
		protocol_analyzer::formatDetails(bloomPayload).find(
			"Opaque binary (not decoded as text)") != std::string::npos,
		"correlated BLOM bytes produce an ASCII-only opaque payload result");
	const auto shortBloomPayload =
		analyzeBinaryPayload("ADC", "blom", 100, 92408);
	expect(shortBloomPayload.status == Status::Warning,
		"correlated binary payload size mismatches are visible without decoding bytes");

	{
		// ---- Bloom-filter payload tracking -------------------------------------------
		// The host flags the filter's raw bytes as binary and delivers them as their own
		// event after the HSND line, so the tracker has to connect the two.
		using protocol_analyzer::PayloadTracker;
		using std::chrono::milliseconds;
		using std::chrono::seconds;
		const auto t0 = PayloadTracker::Clock::now();
		const std::uint64_t hub = 5;
		const std::uint64_t otherHub = 6;
		const auto iget = analyze("ADC", "IGET blom / 0 92408 BK8 BH24");
		const auto hsnd = analyze("ADC", "HSND blom / 0 92408 BK8 BH24");
		const auto payloadCommand = [&](PayloadTracker& tracker, std::uint64_t connection,
			bool sending, std::uint64_t bytes, PayloadTracker::Clock::time_point when)
		{
			return tracker.analyzePayload(connection, sending, "ADC", bytes, when).command;
		};

		PayloadTracker exchange;
		exchange.observeCommand(hub, false, iget, t0);
		exchange.observeCommand(hub, true, hsnd, t0 + milliseconds(20));
		const auto filter = exchange.analyzePayload(hub, true, "ADC", 92408,
			t0 + milliseconds(25));
		expect(filter.binaryPayload && filter.command == "BLOM-DATA" &&
				filter.name == "Bloom filter binary payload" &&
				filter.status == Status::Valid && filter.family == "ADC" &&
				filter.observedBinaryPayloadBytes == 92408 &&
				filter.expectedBinaryPayloadBytes == 92408 &&
				fieldValue(filter, "request") == "Matched" &&
				filter.safeMessage == "<92408-byte BLOM payload omitted>" &&
				formatDetailsContains(filter, "IGET correlation: Matched"),
			"the bytes after an answered IGET blom are named as the Bloom filter");
		expect(payloadCommand(exchange, hub, true, 92408, t0 + milliseconds(30)) ==
				"BINARY-DATA",
			"a Bloom announcement names only the one payload that follows it");

		PayloadTracker unasked;
		unasked.observeCommand(hub, true, hsnd, t0);
		const auto unaskedFilter = unasked.analyzePayload(hub, true, "ADC", 92408,
			t0 + milliseconds(5));
		expect(unaskedFilter.command == "BLOM-DATA" &&
				fieldValue(unaskedFilter, "request") == "Not observed",
			"an HSND blom with no IGET before it still names its filter and says so");

		const auto requestMatched = [&](const char* request, const char* response) {
			PayloadTracker tracker;
			tracker.observeCommand(hub, false, analyze("ADC", request), t0);
			tracker.observeCommand(hub, true, analyze("ADC", response),
				t0 + milliseconds(1));
			return fieldValue(tracker.analyzePayload(hub, true, "ADC", 92408,
				t0 + milliseconds(2)), "request") == "Matched";
		};
		expect(requestMatched("IGET blom / 0 92408 BK8 BH24", "HSND blom / 0 92408 BK8 BH24") &&
				requestMatched("IGET blom / 0 92408 BK8 BH24", "HSND blom / 0 92408 BK8") &&
				!requestMatched("IGET blom / 0 92408 BK8 BH24", "HSND blom / 0 92408 BK7 BH24") &&
				!requestMatched("IGET blom / 0 92408 BK8 BH24", "HSND blom / 0 92408 BK8 BH23") &&
				!requestMatched("IGET blom / 0 92408 BK8 BH24", "HSND blom / 0 46200 BK8 BH24"),
			"an HSND answers an IGET that has its size and the hash parameters it repeats");

		PayloadTracker scoped;
		scoped.observeCommand(hub, true, hsnd, t0);
		expect(payloadCommand(scoped, otherHub, true, 92408, t0 + milliseconds(1)) ==
					"BINARY-DATA" &&
				payloadCommand(scoped, hub, false, 92408, t0 + milliseconds(2)) ==
					"BINARY-DATA" &&
				payloadCommand(scoped, hub, true, 92408, t0 + milliseconds(3)) ==
					"BLOM-DATA",
			"a Bloom announcement applies to its own connection and direction only");

		PayloadTracker interleaved;
		interleaved.observeCommand(hub, true, hsnd, t0);
		interleaved.observeCommand(hub, true, analyze("ADC", "BMSG AAAA hello"),
			t0 + milliseconds(1));
		interleaved.observeCommand(hub, false, analyze("ADC", "IMSG hello"),
			t0 + milliseconds(2));
		expect(payloadCommand(interleaved, hub, true, 92408, t0 + milliseconds(3)) ==
				"BLOM-DATA",
			"ordinary lines between the announcement and the filter do not disturb it");

		PayloadTracker aging;
		aging.observeCommand(hub, true, hsnd, t0);
		expect(payloadCommand(aging, hub, true, 92408, t0 + seconds(5)) == "BINARY-DATA",
			"an announcement that its filter never followed expires");
		PayloadTracker slowClient;
		slowClient.observeCommand(hub, false, iget, t0);
		slowClient.observeCommand(hub, true, hsnd, t0 + seconds(20));
		PayloadTracker lateClient;
		lateClient.observeCommand(hub, false, iget, t0);
		lateClient.observeCommand(hub, true, hsnd, t0 + seconds(40));
		expect(fieldValue(slowClient.analyzePayload(hub, true, "ADC", 92408,
						t0 + seconds(21)), "request") == "Matched" &&
				fieldValue(lateClient.analyzePayload(hub, true, "ADC", 92408,
						t0 + seconds(41)), "request") == "Not observed",
			"an IGET can be answered for a while but not indefinitely");

		PayloadTracker ignored;
		ignored.observeCommand(hub, false, hsnd, t0);
		ignored.observeCommand(hub, true, analyze("ADC", "HSND blom / 0 0 BK8"), t0);
		ignored.observeCommand(hub, true, analyze("ADC",
			"HSND file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 42"), t0);
		ignored.observeCommand(hub, true, analyze("NMDC", "$Search Hub:me T?F?0?1?x"), t0);
		auto notAdc = hsnd;
		notAdc.family = "NMDC";
		ignored.observeCommand(hub, true, notAdc, t0);
		expect(payloadCommand(ignored, hub, true, 92408, t0 + milliseconds(1)) ==
				"BINARY-DATA",
			"only an outgoing ADC HSND blom with a size announces a payload");
		PayloadTracker outgoingRequest;
		outgoingRequest.observeCommand(hub, true, iget, t0);
		outgoingRequest.observeCommand(hub, true, hsnd, t0 + milliseconds(1));
		expect(fieldValue(outgoingRequest.analyzePayload(hub, true, "ADC", 92408,
					t0 + milliseconds(2)), "request") == "Not observed",
			"only an IGET received from the hub counts as the request");

		PayloadTracker replaced;
		replaced.observeCommand(hub, true, analyze("ADC", "HSND blom / 0 1024 BK8 BH24"), t0);
		replaced.observeCommand(hub, true, hsnd, t0 + milliseconds(1));
		const auto newest = replaced.analyzePayload(hub, true, "ADC", 92408,
			t0 + milliseconds(2));
		expect(newest.command == "BLOM-DATA" && newest.expectedBinaryPayloadBytes == 92408 &&
				newest.status == Status::Valid &&
				payloadCommand(replaced, hub, true, 92408, t0 + milliseconds(3)) ==
					"BINARY-DATA",
			"the newest announcement on a connection replaces the older one");

		PayloadTracker shortFilter;
		shortFilter.observeCommand(hub, true, hsnd, t0);
		const auto cut = shortFilter.analyzePayload(hub, true, "ADC", 100,
			t0 + milliseconds(1));
		PayloadTracker hugeFilter;
		hugeFilter.observeCommand(hub, true, hsnd, t0);
		const auto huge = hugeFilter.analyzePayload(hub, true, "ADC",
			(std::numeric_limits<std::uint64_t>::max)(), t0 + milliseconds(1));
		expect(cut.command == "BLOM-DATA" && cut.status == Status::Warning &&
				cut.observedBinaryPayloadBytes == 100 &&
				huge.command == "BLOM-DATA" && huge.status == Status::Warning &&
				isValidUtf8(protocol_analyzer::formatDetails(huge)),
			"a filter whose size differs from the announced size is flagged, whatever its size");

		PayloadTracker cleared;
		cleared.observeCommand(hub, false, iget, t0);
		cleared.observeCommand(hub, true, hsnd, t0 + milliseconds(1));
		cleared.reset();
		const auto afterClear = payloadCommand(cleared, hub, true, 92408, t0 + milliseconds(2));
		cleared.observeCommand(hub, true, hsnd, t0 + milliseconds(3));
		expect(afterClear == "BINARY-DATA" &&
				fieldValue(cleared.analyzePayload(hub, true, "ADC", 92408,
					t0 + milliseconds(4)), "request") == "Not observed",
			"clearing the capture makes the tracker forget requests and announcements");

		PayloadTracker crowded;
		for(std::uint64_t connection = 1; connection <= 100; ++connection) {
			crowded.observeCommand(connection, false, iget, t0);
		}
		for(std::uint64_t connection = 1; connection <= 100; ++connection) {
			crowded.observeCommand(connection, true, hsnd, t0 + milliseconds(1));
		}
		const auto forgotten = payloadCommand(crowded, 1, true, 92408, t0 + milliseconds(2));
		const auto remembered = crowded.analyzePayload(100, true, "ADC", 92408,
			t0 + milliseconds(2));
		PayloadTracker evicted;
		for(std::uint64_t connection = 1; connection <= 100; ++connection) {
			evicted.observeCommand(connection, false, iget, t0);
		}
		evicted.observeCommand(1, true, hsnd, t0 + milliseconds(1));
		expect(forgotten == "BINARY-DATA" && remembered.command == "BLOM-DATA" &&
				fieldValue(remembered, "request") == "Matched" &&
				fieldValue(evicted.analyzePayload(1, true, "ADC", 92408,
					t0 + milliseconds(2)), "request") == "Not observed",
			"the tracker holds a bounded number of requests and announcements");
	}
	const auto invalidAdcRecursiveFile = analyze("ADC",
		"CGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 -1 RE1");
	expect(invalidAdcRecursiveFile.status == Status::Invalid,
		"ADC rejects RE on non-list GET transfers");
	const auto invalidAdcTthListFile = analyze("ADC",
		"CSND file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 42 TL1");
	expect(invalidAdcTthListFile.status == Status::Invalid,
		"ADC rejects TL on non-list SND transfers");
	const auto invalidAdcFlags = analyze("ADC",
		"CGET list /Shared/ 0 -1 RE0 TL0 ZL0");
	expect(invalidAdcFlags.status == Status::Invalid,
		"ADC transfer flags require the exact value 1");
	const auto invalidAdcRequesterId = analyze("ADC",
		"CGET list /Shared/ 0 -1 IDABC1");
	const auto invalidAdcDownloadedBytes = analyze("ADC",
		"CGET list /Shared/ 0 -1 DB-1");
	expect(invalidAdcRequesterId.status == Status::Invalid &&
		invalidAdcDownloadedBytes.status == Status::Invalid,
		"ADC GET validates requester SID and downloaded-byte fields");
	const auto invalidAdcSendGetFields = analyze("ADC",
		"CSND list /Shared/ 0 42 IDABCD DB42");
	expect(invalidAdcSendGetFields.status == Status::Invalid &&
		hasFieldName(invalidAdcSendGetFields, "ID",
			"Requester SID (GET-only)") &&
		hasFieldName(invalidAdcSendGetFields, "DB",
			"Downloaded and verified bytes (GET-only)"),
		"ADC SND rejects and labels GET-only ID and DB fields");
	const auto invalidAdcListIdentifier = analyze("ADC",
		"CGET list Shared 0 -1");
	const auto invalidAdcListStart = analyze("ADC",
		"CGET list /Shared/ 1 -1");
	const auto invalidAdcStart = analyze("ADC",
		"CGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA -1 42");
	const auto invalidAdcGetCount = analyze("ADC",
		"CGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 -2");
	const auto invalidAdcSendCount = analyze("ADC",
		"CSND file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 -1");
	expect(invalidAdcListIdentifier.status == Status::Invalid &&
		invalidAdcListStart.status == Status::Invalid &&
		invalidAdcStart.status == Status::Invalid &&
		invalidAdcGetCount.status == Status::Invalid &&
		invalidAdcSendCount.status == Status::Invalid,
		"ADC validates list paths, start positions, and GET/SND byte counts");
	const auto adcQuit = analyze("ADC", "IQUI ABCD IDWXYZ RDadc://next.example");
	expect(hasFieldName(adcQuit, "ID", "Disconnect initiator SID") &&
		hasFieldName(adcQuit, "RD", "Redirect URL"),
		"ADC QUI fields do not inherit INF meanings");
	const auto adcCommand = analyze("ADC",
		"ICMD Tools/Test CT4 CO1 TTMSG\\s+test");
	expect(hasFieldName(adcCommand, "CT", "Command context") &&
		hasFieldName(adcCommand, "CO", "Constrained execution"),
		"ADC CMD fields use user-command meanings");
	const auto adcCinf = analyze("ADC", "CINF PM1 CO3");
	expect(hasFieldName(adcCinf, "PM", "Private-message connection") &&
		hasFieldName(adcCinf, "CO", "Connection count"),
		"ADC CINF resolves CCPM and MCN1 field collisions");
	const auto onlineIdentity = analyze("ADC",
		"BOID ABCD LoL SUtest SEkr");
	expect(fieldValue(onlineIdentity, "service") == "LoL" &&
		hasFieldName(onlineIdentity, "SU", "Summoner name") &&
		hasFieldName(onlineIdentity, "SE", "Region") &&
		fieldValue(onlineIdentity, "SU") == "test",
		"ADC OID applies field labels documented for its known service");
	const auto unknownOnlineIdentity = analyze("ADC",
		"BOID ABCD VendorService SUaccount SEzone");
	expect(hasFieldName(unknownOnlineIdentity, "SU", "Service-specific field") &&
		hasFieldName(unknownOnlineIdentity, "SE", "Service-specific field") &&
		fieldValue(unknownOnlineIdentity, "SU") == "account",
		"ADC OID leaves unknown-service fields generic");
	const auto onlineIdentityRequest = analyze("ADC", "HOIR mslive");
	expect(fieldValue(onlineIdentityRequest, "service") == "mslive",
		"ADC OIR decodes its required positional service");
	const auto onlineIdentityResponse = analyze("ADC",
		"BOIR ABCD Google EMexample@gmail.com");
	expect(fieldValue(onlineIdentityResponse, "service") == "Google" &&
		hasFieldName(onlineIdentityResponse, "EM", "Email address"),
		"ADC OIR response decodes known service-specific response fields");
	const auto missingInfField = analyze("ADC",
		"ISTA 241 Missing\\sINF\\sfield FMNI FBID FCINF");
	expect(hasFieldName(missingInfField, "FM", "Missing required INF field") &&
		hasFieldName(missingInfField, "FB", "Invalid INF field"),
		"ADC STA decodes missing and invalid INF field identifiers");
	const auto nat = analyze("ADC",
		"DNAT ABCD EFGH ADC/1.0 1511 traversal-token");
	expect(nat.known && nat.category == "Connection" &&
		fieldValue(nat, "port") == "1511",
		"ADC NATT NAT command is structurally decoded");
	const auto typing = analyze("ADC", "FTPN ABCD +TYPE 11");
	expect(typing.known && typing.category == "Chat" &&
		fieldValue(typing, "state") == "11",
		"ADC TYPE typing notification is detected");
	const std::string adcCid(39, 'A');
	const auto partial = analyze("ADC",
		"UPSR " + adcCid + " HIexample.org:1511 U40 TR" + adcCid +
		" PC1 PI0,1");
	expect(partial.known && partial.category == "Transfer" &&
		fieldValue(partial, "PI") == "0,1",
		"ADC PFSR partial-file command is detected");
	const auto airDcTcp = analyze("ADC",
		"ITCP I4192.0.2.10 P41511 TOreachability-token");
	expect(airDcTcp.known && airDcTcp.category == "Connection" &&
		fieldValue(airDcTcp, "P4") == "1511",
		"AirDC HBRI TCP command is detected");
	const auto airDcPmi = analyze("ADC", "CPMI SN1 TP1");
	expect(airDcPmi.known && airDcPmi.category == "Chat" &&
		fieldValue(airDcPmi, "TP") == "1",
		"AirDC private-message information command is detected");
	const auto airDcBundle = analyze("ADC",
		"UPBD " + adcCid + " HIexample.org:1511 BU42 TH" + adcCid + " RE1");
	expect(airDcBundle.known && airDcBundle.category == "Transfer" &&
		fieldValue(airDcBundle, "BU") == "42",
		"AirDC partial-bundle command is detected");

	const std::string privateId = "THISPRIVATEIDMUSTNOTLEAK";
	const auto privateInf = analyze("ADC",
		"HINF IDPUBLIC PD" + privateId + " NIalice");
	expect(privateInf.sensitive && !containsSecret(privateInf, privateId),
		"ADC private ID is redacted from every presentation surface");
	expect(privateInf.safeMessage.find("PD<redacted>") != std::string::npos,
		"ADC private-ID field structure remains visible after redaction");
	AnalysisOptions diagnosticOptions;
	diagnosticOptions.redactSensitiveValues = false;
	const auto visiblePrivateInf = analyze("ADC",
		"HINF IDPUBLIC PD" + privateId + " NIalice", diagnosticOptions);
	expect(visiblePrivateInf.sensitive && !visiblePrivateInf.redactionEnabled &&
		fieldValue(visiblePrivateInf, "PD") == privateId &&
		visiblePrivateInf.safeMessage.find(privateId) != std::string::npos &&
		protocol_analyzer::formatDetails(visiblePrivateInf).find(
			"Raw (redaction disabled):") != std::string::npos,
		"diagnostic analysis exposes ADC sensitive values when redaction is disabled");

	const std::string pasSecret = "PASSWORDRESPONSEHASH";
	const auto pas = analyze("ADC", "HPAS " + pasSecret);
	expect(pas.sensitive && !containsSecret(pas, pasSecret),
		"ADC password response is redacted");
	const std::string pasMetadata = "PAS_EXTENSION_SECRET";
	const auto extendedPas = analyze("ADC",
		"HPAS " + pasSecret + " XX" + pasMetadata);
	expect(extendedPas.status == Status::Valid &&
		!containsSecret(extendedPas, pasSecret) &&
		!containsSecret(extendedPas, pasMetadata) &&
		fieldValue(extendedPas, "XX") == "<redacted>",
		"ADC PAS accepts named extension fields while redacting their values");
	const std::string sudpKey = "SUDPKEYMUSTNOTLEAK";
	const auto encryptedSearch = analyze("ADC",
		"USCH " + adcCid + " TR" + adcCid + " KY" + sudpKey);
	expect(encryptedSearch.sensitive && !containsSecret(encryptedSearch, sudpKey) &&
		encryptedSearch.safeMessage.find("KY<redacted>") != std::string::npos,
		"ADC SUDP encryption keys are redacted from every presentation surface");

	const auto badEscape = analyze("ADC", "IINF NIbroken\\");
	expect(badEscape.status == Status::Invalid,
		"incomplete ADC escape sequence is invalid");
	const auto badSid = analyze("ADC", "BINF bad! NIalice");
	expect(badSid.status == Status::Invalid,
		"invalid ADC SID is rejected by validation");
	const auto unknownAdc = analyze("ADC", "BXYZ ABCD AAvalue");
	expect(!unknownAdc.known && unknownAdc.status == Status::Warning &&
		unknownAdc.safeMessage.find("BXYZ") != std::string::npos,
		"unknown ADC actions are preserved with a warning");
	const auto positionalAdc = analyze("ADC", "HXYZ /vendor/path plain\\svalue");
	expect(!positionalAdc.known && positionalAdc.status == Status::Warning &&
		fieldValue(positionalAdc, "arg1") == "/vendor/path",
		"unknown ADC actions preserve positional extension parameters");

	const std::string batchedAdcSecret = "BATCHED_ADC_SECRET";
	const auto batchedAdc = analyze("ADC",
		"IINF NIhub\r\nHPAS " + batchedAdcSecret + "\r\n");
	expect(!containsSecret(batchedAdc, batchedAdcSecret),
		"credential scanning redacts additional ADC frames defensively");

	const std::string password = "correct horse battery staple";
	const auto myPass = analyze("NMDC", "$MyPass " + password + "|");
	expect(myPass.command == "$MyPass" && myPass.sensitive &&
		!containsSecret(myPass, password),
		"NMDC password is redacted from table, details, and fields");
	expect(myPass.safeMessage == "$MyPass <redacted>|",
		"NMDC password redaction preserves command framing");
	const auto visibleMyPass = analyze("NMDC", "$MyPass " + password + "|",
		diagnosticOptions);
	expect(visibleMyPass.sensitive && !visibleMyPass.redactionEnabled &&
		fieldValue(visibleMyPass, "secret") == password &&
		visibleMyPass.safeMessage == "$MyPass " + password + "|" &&
		visibleMyPass.summary.find("visible") != std::string::npos &&
		containsSecret(visibleMyPass, password),
		"diagnostic analysis exposes NMDC authentication values when redaction is disabled");
	const std::string batchedNmdcSecret = "BATCHED_NMDC_SECRET";
	const auto batchedNmdc = analyze("NMDC",
		"$Hello alice|$MyPass " + batchedNmdcSecret + "|");
	expect(!containsSecret(batchedNmdc, batchedNmdcSecret) &&
		batchedNmdc.safeMessage.find("$MyPass <redacted>|") != std::string::npos,
		"credential scanning redacts additional NMDC frames defensively");
	const auto nmdcKeepAlive = analyze("NMDC", "|");
	expect(nmdcKeepAlive.command == "KEEPALIVE" &&
		nmdcKeepAlive.name == "Keep-alive" &&
		nmdcKeepAlive.category == "Control" &&
		nmdcKeepAlive.routing == "Connection" &&
		nmdcKeepAlive.status == Status::Valid &&
		nmdcKeepAlive.warnings.empty() &&
		nmdcKeepAlive.summary == "NMDC keep-alive" &&
		nmdcKeepAlive.safeMessage == "|",
		"NMDC delimiter-only keep-alive is valid and visibly classified");
	const auto strippedNmdcKeepAlive = analyze("NMDC", "");
	expect(strippedNmdcKeepAlive.command == "KEEPALIVE" &&
		strippedNmdcKeepAlive.name == "Keep-alive" &&
		strippedNmdcKeepAlive.category == "Control" &&
		strippedNmdcKeepAlive.routing == "Connection" &&
		strippedNmdcKeepAlive.status == Status::Valid &&
		strippedNmdcKeepAlive.warnings.empty() &&
		strippedNmdcKeepAlive.summary == "NMDC keep-alive" &&
		strippedNmdcKeepAlive.safeMessage == "|",
		"delimiter-stripped incoming NMDC keep-alive remains visible");

	const auto myInfo = analyze("NMDC",
		"$MyINFO $ALL alice <++ V:0.881,M:A,H:1/0/0,S:3>$ "
		"$LAN(T3)1$alice@example.invalid$1073741824$|");
	expect(myInfo.command == "$MyINFO" && fieldValue(myInfo, "nick") == "alice",
		"NMDC MyINFO nickname is decoded");
	expect(myInfo.summary.find("1.00 GiB") != std::string::npos,
		"NMDC MyINFO share size is summarized");
	expect(fieldValue(myInfo, "connection") == "LAN(T3)" &&
		fieldValue(myInfo, "status") == "49 (0x31)" &&
		fieldValue(myInfo, "status.normal") == "Set" &&
		fieldValue(myInfo, "status.tls") == "Set" &&
		fieldValue(myInfo, "status.nat") == "Set",
		"NMDC MyINFO separates and decodes its combined status byte");

	auto myInfoWithStatus = [](unsigned char status) {
		std::string message =
			"$MyINFO $ALL status-user Test$ $LAN(T3)";
		message.push_back(static_cast<char>(status));
		message += "$status@example.invalid$42$|";
		return protocol_analyzer::analyze("NMDC", message);
	};
	const auto everyNmdcStatus = myInfoWithStatus(0xffU);
	expect(everyNmdcStatus.status == Status::Valid &&
		fieldValue(everyNmdcStatus, "status") == "255 (0xFF)" &&
		fieldValue(everyNmdcStatus, "status.normal") == "Set" &&
		fieldValue(everyNmdcStatus, "status.away") == "Set" &&
		fieldValue(everyNmdcStatus, "status.server") == "Set" &&
		fieldValue(everyNmdcStatus, "status.fireball") == "Set" &&
		fieldValue(everyNmdcStatus, "status.tls") == "Set" &&
		fieldValue(everyNmdcStatus, "status.nat") == "Set" &&
		fieldValue(everyNmdcStatus, "status.ipv4") == "Set" &&
		fieldValue(everyNmdcStatus, "status.ipv6") == "Set",
		"NMDC MyINFO detects every documented status and capability bit");
	const auto whitespaceNmdcStatus = myInfoWithStatus(0x20U);
	expect(whitespaceNmdcStatus.status == Status::Valid &&
		fieldValue(whitespaceNmdcStatus, "connection") == "LAN(T3)" &&
		fieldValue(whitespaceNmdcStatus, "status") == "32 (0x20)" &&
		fieldValue(whitespaceNmdcStatus, "status.nat") == "Set" &&
		fieldValue(whitespaceNmdcStatus, "status.normal").empty(),
		"NMDC MyINFO preserves and decodes a whitespace-valued status byte");

	const auto search = analyze("NMDC",
		"$Search 192.0.2.1:412 T?T?500000?1?Linux$ISO|");
	expect(search.command == "$Search" &&
		fieldValue(search, "pattern") == "Linux ISO",
		"NMDC active search structure decodes dollar word separators");
	const auto literalDollarSearch = analyze("NMDC",
		"$Search Hub:alice F?F?0?1?cost&#36;value|");
	expect(fieldValue(literalDollarSearch, "pattern") == "cost$value",
		"NMDC search decoding preserves escaped literal dollar signs");

	// Every NMDC escape form, in the middle of a value and flush against its
	// end. A decoder that compares a longer window than the literal it tests
	// only recognizes a sequence when it is the last thing in the value.
	struct NmdcEscapeCase {
		const char* wire;
		const char* decoded;
		const char* message;
	};
	const NmdcEscapeCase nmdcEscapeCases[] = {
		{ "<alice> left&#124;right|", "left|right",
			"NMDC chat decodes an escaped pipe in the middle of the text" },
		{ "<alice> trailing&#124;|", "trailing|",
			"NMDC chat decodes an escaped pipe at the end of the text" },
		{ "<alice> cost&#36;value|", "cost$value",
			"NMDC chat decodes an escaped dollar sign in the middle of the text" },
		{ "<alice> this&amp;that|", "this&that",
			"NMDC chat decodes an escaped ampersand in the middle of the text" },
		{ "<alice> a/%DCN036%/b/%DCN124%/c|", "a$b|c",
			"NMDC chat decodes the legacy /%DCNxxx%/ pipe and dollar escapes" },
		{ "<alice> &#124;&#36;&amp;&#124;|", "|$&|",
			"NMDC chat decodes adjacent escapes without losing or shifting one" },
		{ "<alice> t/%DCN005%/u/%DCN096%/v/%DCN126%/w|",
			// The decoded ENQ control character is shown escaped, never raw.
			"t\\x05u`v~w",
			"NMDC chat decodes the legacy /%DCN005%/, /%DCN096%/ and /%DCN126%/ escapes" },
		{ "<alice> keep/%DCN000%/literal|", "keep/%DCN000%/literal",
			"NMDC chat does not decode the forbidden /%DCN000%/ escape" },
		{ "<alice> &#12;&amp;#36;&#124|", "&#12;&#36;&#124",
			"NMDC chat leaves unknown and already-escaped sequences alone" },
	};
	for(const auto& escapeCase : nmdcEscapeCases) {
		expect(fieldValue(analyze("NMDC", escapeCase.wire), "text") ==
			escapeCase.decoded, escapeCase.message);
	}
	expect(fieldValue(analyze("NMDC", "<a&#124;b> hi|"), "nick") == "a|b",
		"NMDC chat decodes an escaped pipe in the nickname");
	const auto linkedSearch = analyze("NMDC",
		"$MultiSearch 192.0.2.1:412 F?F?0?1?manual|");
	expect(linkedSearch.known && linkedSearch.category == "Search",
		"documented linked-hub NMDC commands are classified");
	const std::string shortTth(39, 'A');
	const auto shortActive = analyze("NMDC",
		"$SA " + shortTth + " 192.0.2.1:412|");
	expect(shortActive.known && shortActive.status == Status::Valid &&
		fieldValue(shortActive, "endpoint") == "192.0.2.1:412",
		"NMDC TTHS short active search is decoded");
	const auto shortPassive = analyze("NMDC",
		"$SP " + shortTth + " alice|");
	expect(shortPassive.known && fieldValue(shortPassive, "nick") == "alice",
		"NMDC TTHS short passive search is decoded");
	const auto operatorCommand = analyze("NMDC", "$SetTopic Protocol testing|");
	expect(operatorCommand.known && operatorCommand.category == "Hub",
		"documented operator extension commands are classified");
	const auto nickRule = analyze("NMDC",
		"$NickRule Min 3$$Max 64$$Char 32 60 62$$Pref [ISP]|");
	expect(nickRule.known && fieldValue(nickRule, "Min") == "3" &&
		fieldValue(nickRule, "Pref") == "[ISP]",
		"NMDC nickname-rule extension is decoded");
	const auto searchRule = analyze("NMDC",
		"$SearchRule Min 3$$Max 256$$Num 1$$Int 4$$IntPas 6$$Share 1024|");
	expect(searchRule.known && fieldValue(searchRule, "IntPas") == "6" &&
		fieldValue(searchRule, "Share") == "1024",
		"NMDC search-rule extension is decoded");
	const auto badNick = analyze("NMDC", "$BadNick Pref [ISP1] [ISP2]|");
	expect(badNick.known && badNick.category == "Status" &&
		fieldValue(badNick, "Pref") == "[ISP1] [ISP2]",
		"NMDC nickname-rule violation is decoded");
	const auto hubLogo = analyze("NMDC",
		"$SetLogo https://example.invalid/hub-logo.png|");
	expect(hubLogo.known && fieldValue(hubLogo, "url").find("https://") == 0,
		"NMDC hub-logo extension is decoded without fetching its URL");
	const auto hubUrl = analyze("NMDC", "$MyHubURL hub.example:411|");
	expect(hubUrl.known && fieldValue(hubUrl, "url") == "hub.example:411",
		"NMDC HubURL response is decoded");
	const auto nmdcSupports = analyze("NMDC",
		"$Supports ADCGet TTHS NickRule SearchRule HubURL ZPipe0|");
	expect(nmdcSupports.known &&
		fieldName(nmdcSupports, "feature").find("ADC-style transfers") !=
			std::string::npos &&
		nmdcSupports.summary.find("6 recognized") != std::string::npos,
		"NMDC support tokens are identified by extension name");
	const auto nmdcNetworkSupports = analyze("NMDC", "$Supports IP64 TLS|");
	expect(fieldName(nmdcNetworkSupports, "feature").find(
			"IPv6 capability and dual-address reporting") != std::string::npos &&
		protocol_analyzer::formatDetails(nmdcNetworkSupports).find(
			"TLS-encrypted client-to-client connections") != std::string::npos,
		"NMDC IP64 and TLS feature names describe their actual capabilities");

	const auto adcGet = analyze("NMDC",
		"$ADCGET list /Shared\\sFiles/ 0 -1 RE1 TL1 IDABCD DB42|");
	expect(adcGet.command == "$ADCGET" &&
		adcGet.status == Status::Valid &&
		fieldValue(adcGet, "identifier") == "/Shared Files/" &&
		hasFieldName(adcGet, "RE", "Recursive file-list request") &&
		hasFieldName(adcGet, "TL", "TTH list requested") &&
		hasFieldName(adcGet, "DB", "Downloaded and verified bytes"),
		"NMDC ADCGET parses ADC-escaped identifiers without shifting fields");
	const auto legacyEscapedAdcGet = analyze("NMDC",
		"$ADCGET list /Legacy\\ Folder/ 0 -1 RE1|");
	expect(legacyEscapedAdcGet.status == Status::Valid &&
		fieldValue(legacyEscapedAdcGet, "identifier") == "/Legacy Folder/" &&
		fieldValue(legacyEscapedAdcGet, "start") == "0",
		"NMDC ADCGET accepts the deployed legacy backslash-space escape");
	const auto escapedControlAdcGet = analyze("NMDC",
		"$ADCGET list /Line\\nName\\\\Path/ 0 -1|");
	expect(escapedControlAdcGet.status == Status::Valid &&
		fieldValue(escapedControlAdcGet, "identifier") ==
			"/Line\\nName\\Path/",
		"NMDC ADCGET decodes ADC newline and backslash escapes");
	const auto adcGetNoHtmlDecode = analyze("NMDC",
		"$ADCGET file TTH/abc&#36;def 0 -1 ZL1|");
	expect(fieldValue(adcGetNoHtmlDecode, "identifier") ==
			"TTH/abc&#36;def" &&
		hasFieldName(adcGetNoHtmlDecode, "ZL", "Compressed transfer requested"),
		"NMDC ADCGET uses ADC escaping and does not apply NMDC HTML decoding");
	const auto adcSend = analyze("NMDC",
		"$ADCSND list /Shared\\sFiles/ 0 42 TL1|");
	expect(adcSend.status == Status::Valid &&
		hasFieldName(adcSend, "TL", "TTH list included"),
		"NMDC ADCSND TL reports that a TTH list is included");
	const auto invalidNmdcRecursiveFile = analyze("NMDC",
		"$ADCGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
		"0 -1 RE1|");
	expect(invalidNmdcRecursiveFile.status == Status::Invalid,
		"NMDC ADCGET rejects RE on non-list transfers");
	const auto invalidNmdcTthListFile = analyze("NMDC",
		"$ADCSND file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
		"0 42 TL1|");
	expect(invalidNmdcTthListFile.status == Status::Invalid,
		"NMDC ADCSND rejects TL on non-list transfers");
	const auto invalidNmdcFlags = analyze("NMDC",
		"$ADCGET list /Shared/ 0 -1 RE0 TL0 ZL0|");
	expect(invalidNmdcFlags.status == Status::Invalid,
		"NMDC ADC transfer flags require the exact value 1");
	const auto invalidNmdcRequesterId = analyze("NMDC",
		"$ADCGET list /Shared/ 0 -1 IDABC1|");
	const auto invalidNmdcDownloadedBytes = analyze("NMDC",
		"$ADCGET list /Shared/ 0 -1 DBnot-a-number|");
	expect(invalidNmdcRequesterId.status == Status::Invalid &&
		invalidNmdcDownloadedBytes.status == Status::Invalid,
		"NMDC ADCGET validates requester SID and downloaded-byte fields");
	const auto invalidNmdcSendGetFields = analyze("NMDC",
		"$ADCSND list /Shared/ 0 42 IDABCD DB42|");
	expect(invalidNmdcSendGetFields.status == Status::Invalid &&
		hasFieldName(invalidNmdcSendGetFields, "ID",
			"Requester SID (ADCGET-only)") &&
		hasFieldName(invalidNmdcSendGetFields, "DB",
			"Downloaded and verified bytes (ADCGET-only)"),
		"NMDC ADCSND rejects and labels ADCGET-only ID and DB fields");
	const auto invalidNmdcListIdentifier = analyze("NMDC",
		"$ADCGET list Shared 0 -1|");
	const auto invalidNmdcListStart = analyze("NMDC",
		"$ADCGET list /Shared/ 1 -1|");
	const auto invalidNmdcStart = analyze("NMDC",
		"$ADCGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA -1 42|");
	const auto invalidNmdcGetCount = analyze("NMDC",
		"$ADCGET file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 -2|");
	const auto invalidNmdcSendCount = analyze("NMDC",
		"$ADCSND file TTH/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0 -1|");
	expect(invalidNmdcListIdentifier.status == Status::Invalid &&
		invalidNmdcListStart.status == Status::Invalid &&
		invalidNmdcStart.status == Status::Invalid &&
		invalidNmdcGetCount.status == Status::Invalid &&
		invalidNmdcSendCount.status == Status::Invalid,
		"NMDC validates list paths, start positions, and ADCGET/ADCSND counts");

	const auto privateMessage = analyze("NMDC",
		"$To: john From: peter $<peter> dogs are cute|");
	expect(privateMessage.command == "$To:" &&
		fieldValue(privateMessage, "target") == "john" &&
		fieldValue(privateMessage, "sender") == "peter" &&
		fieldValue(privateMessage, "display") == "peter" &&
		fieldValue(privateMessage, "text") == "dogs are cute",
		"NMDC private-message fields are decoded structurally");
	const auto mismatchedPrivateMessage = analyze("NMDC",
		"$To: john From: peter $<mallory> suspicious|");
	expect(mismatchedPrivateMessage.status == Status::Warning,
		"NMDC private messages warn when sender display names disagree");
	const auto mainChatPrivate = analyze("NMDC",
		"$MCTo: john $peter Cats are cute|");
	expect(mainChatPrivate.command == "$MCTo:" &&
		mainChatPrivate.name == "Main-chat-style private message" &&
		fieldValue(mainChatPrivate, "target") == "john" &&
		fieldValue(mainChatPrivate, "sender") == "peter" &&
		fieldValue(mainChatPrivate, "text") == "Cats are cute",
		"NMDC MCTo is decoded as a single-target main-chat-style message");
	const auto colonlessPrivate = analyze("NMDC",
		"$To john From: peter $<peter> invalid form|");
	expect(!colonlessPrivate.known,
		"NMDC private-message commands require their trailing colon");

	const std::string srSeparator(1, '\x05');
	const auto fileResult = analyze("NMDC",
		"$SR User1 ponies.txt" + srSeparator + "437 3/4" + srSeparator +
		"TTH:" + shortTth + " (192.0.2.1:411)" + srSeparator + "User2|");
	expect(fieldValue(fileResult, "source") == "User1" &&
		fieldValue(fileResult, "result") == "ponies.txt" &&
		fieldValue(fileResult, "size") == "437" &&
		fieldValue(fileResult, "free") == "3" &&
		fieldValue(fileResult, "total") == "4" &&
		fieldValue(fileResult, "TTH") == shortTth &&
		fieldValue(fileResult, "target") == "User2",
		"NMDC file search results expose source, size, slots, TTH, and target");
	const auto directoryResult = analyze("NMDC",
		"$SR User5 images 0/4" + srSeparator +
		"Testhub (192.0.2.1:411)|");
	expect(hasFieldName(directoryResult, "result", "Directory name") &&
		fieldValue(directoryResult, "result") == "images" &&
		fieldValue(directoryResult, "free") == "0" &&
		fieldValue(directoryResult, "hub") == "Testhub",
		"NMDC directory search results decode their distinct field layout");
	const auto invalidNumericResult = analyze("NMDC",
		"$SR User1 ponies.txt" + srSeparator + "not-a-size 5/4" +
		srSeparator + "Testhub (:70000)|");
	expect(invalidNumericResult.status == Status::Invalid,
		"NMDC search results validate size, slots, host, and port metadata");
	const auto missingEndpointResult = analyze("NMDC",
		"$SR User5 images 0/4" + srSeparator + "Testhub|");
	expect(missingEndpointResult.status == Status::Invalid,
		"NMDC search results require their hub endpoint");
	const auto emptyPassiveTargetResult = analyze("NMDC",
		"$SR User5 images 0/4" + srSeparator +
		"Testhub (192.0.2.1:411)" + srSeparator + "|");
	expect(emptyPassiveTargetResult.status == Status::Invalid,
		"NMDC search results reject an explicit empty passive target");

	const auto classicCtm = analyze("NMDC",
		"$ConnectToMe john 192.0.2.1:412S|");
	expect(fieldValue(classicCtm, "remote") == "john" &&
		fieldValue(classicCtm, "endpoint") == "192.0.2.1:412" &&
		fieldValue(classicCtm, "TLS") == "Requested",
		"NMDC classic ConnectToMe and TLS suffix are decoded");
	const auto modernCtm = analyze("NMDC",
		"$ConnectToMe peter john 192.0.2.1:412|");
	expect(fieldValue(modernCtm, "sender") == "peter" &&
		fieldValue(modernCtm, "remote") == "john",
		"NMDC modern ConnectToMe distinguishes sender and remote nickname");
	const auto natCtm = analyze("NMDC",
		"$ConnectToMe Client1 192.0.2.1:412NS Client2|");
	expect(fieldValue(natCtm, "remote") == "Client1" &&
		fieldValue(natCtm, "peer") == "Client2" &&
		fieldValue(natCtm, "NAT") == "Initiator" &&
		fieldValue(natCtm, "TLS") == "Requested",
		"NMDC NAT ConnectToMe suffixes and peer nickname are decoded");
	const auto natResponderCtm = analyze("NMDC",
		"$ConnectToMe Client2 192.0.2.2:412R|");
	expect(natResponderCtm.status == Status::Valid &&
		fieldValue(natResponderCtm, "NAT") == "Responder",
		"NMDC NAT responder R suffix is decoded");
	const auto secureNatResponderCtm = analyze("NMDC",
		"$ConnectToMe Client2 192.0.2.2:412RS|");
	expect(secureNatResponderCtm.status == Status::Valid &&
		fieldValue(secureNatResponderCtm, "NAT") == "Responder" &&
		fieldValue(secureNatResponderCtm, "TLS") == "Requested",
		"NMDC combined NAT responder and TLS suffixes are decoded");
	const auto nonCanonicalNatInitiator = analyze("NMDC",
		"$ConnectToMe Client1 192.0.2.1:412SN Client2|");
	const auto nonCanonicalNatResponder = analyze("NMDC",
		"$ConnectToMe Client2 192.0.2.2:412SR|");
	expect(nonCanonicalNatInitiator.status == Status::Invalid &&
		nonCanonicalNatResponder.status == Status::Invalid,
		"NMDC ConnectToMe requires canonical NS/RS suffix ordering");
	const auto emptyHostCtm = analyze("NMDC", "$ConnectToMe john :412|");
	const auto nonNumericPortCtm = analyze("NMDC",
		"$ConnectToMe john example.invalid:notaport|");
	const auto outOfRangePortCtm = analyze("NMDC",
		"$ConnectToMe john example.invalid:65536|");
	expect(emptyHostCtm.status == Status::Invalid &&
		nonNumericPortCtm.status == Status::Invalid &&
		outOfRangePortCtm.status == Status::Invalid,
		"NMDC ConnectToMe rejects empty hosts and invalid ports");
	const auto reverseCtm = analyze("NMDC",
		"$RevConnectToMe peter john|");
	expect(fieldValue(reverseCtm, "sender") == "peter" &&
		fieldValue(reverseCtm, "remote") == "john",
		"NMDC reverse connection request distinguishes both nicknames");
	const auto advancedCtmRequest = analyze("NMDC",
		"$CTM john$412$00AF|");
	expect(advancedCtmRequest.status == Status::Valid &&
		fieldValue(advancedCtmRequest, "peer") == "john" &&
		fieldValue(advancedCtmRequest, "port") == "412" &&
		fieldValue(advancedCtmRequest, "id") == "00AF",
		"NMDC ACTM request decodes peer, port, and connection ID");
	const auto advancedCtmForward = analyze("NMDC",
		"$CTM 192.0.2.10$1511$00B0|");
	expect(advancedCtmForward.status == Status::Valid &&
		fieldValue(advancedCtmForward, "peer") == "192.0.2.10",
		"NMDC ACTM forwarded request accepts a sender address");
	const auto advancedCtmHandshake = analyze("NMDC", "$CTM A91E|");
	expect(advancedCtmHandshake.status == Status::Valid &&
		fieldValue(advancedCtmHandshake, "id") == "A91E",
		"NMDC ACTM client handshake decodes its four-digit ID");
	const auto advancedReverseCtm = analyze("NMDC", "$RCTM john|");
	expect(advancedReverseCtm.status == Status::Valid &&
		fieldValue(advancedReverseCtm, "remote") == "john",
		"NMDC ACTM reverse request decodes its remote nickname");
	const auto invalidAdvancedCtm = analyze("NMDC",
		"$CTM john$70000$XYZ|");
	expect(invalidAdvancedCtm.status == Status::Invalid,
		"NMDC ACTM validates its port and four-digit hexadecimal ID");

	const auto lock = analyze("NMDC",
		"$Lock EXTENDEDPROTOCOLABC Pk=DCPLUSPLUS0.882Ref=example.com:411|");
	expect(hasFieldName(lock, "Pk", "Legacy implementation identifier"),
		"NMDC Lock Pk is not mislabeled as a cryptographic key");
	const auto version = analyze("NMDC", "$Version 1,0091|");
	expect(version.name == "Legacy client version marker",
		"NMDC Version is classified as a legacy client marker");

	const auto incrementalInfo = analyze("NMDC",
		"$IN john$DNew description$S1024$Ts3 v0.882|");
	expect(fieldValue(incrementalInfo, "nick") == "john" &&
		hasFieldName(incrementalInfo, "D", "Description") &&
		hasFieldName(incrementalInfo, "S", "Share size") &&
		hasFieldName(incrementalInfo, "T.s", "Tag upload slots") &&
		hasFieldName(incrementalInfo, "T.v", "Tag version"),
		"NMDC incremental user information identifiers are decoded");
	const auto hubInfo = analyze("NMDC",
		"$HubINFO Test Hub$hub.example:411$Description$500$1024$2$5$"
		"Public$owner@example.invalid$Public$UTF-8|");
	expect(fieldValue(hubInfo, "name") == "Test Hub" &&
		fieldValue(hubInfo, "address") == "hub.example:411" &&
		fieldValue(hubInfo, "category") == "Public" &&
		fieldValue(hubInfo, "encoding") == "UTF-8",
		"NMDC HubINFO positional fields are decoded");

	const auto compressed = analyze("NMDC",
		std::string("$ZOn ") + "opaque-secret-compressed-data|");
	expect(compressed.sensitive &&
		!containsSecret(compressed, "opaque-secret-compressed-data"),
		"opaque compressed NMDC payload is not exposed or decompressed");
	const auto streamedCompressed = analyze("NMDC",
		std::string("$ZOn|") + "opaque-stream-secret");
	expect(streamedCompressed.sensitive &&
		!containsSecret(streamedCompressed, "opaque-stream-secret"),
		"NMDC ZPipe stream bytes after ZOn are redacted without decompression");

	const auto vendorPassword = analyze("NMDC", "$VendorAuth swordfish|");
	expect(!vendorPassword.known && vendorPassword.sensitive &&
		!containsSecret(vendorPassword, "swordfish"),
		"credential-like vendor commands are conservatively redacted");

	const auto unknownNmdc = analyze("NMDC", "$VendorFeature alpha beta|");
	expect(!unknownNmdc.known && unknownNmdc.status == Status::Warning &&
		unknownNmdc.safeMessage.find("alpha beta") != std::string::npos,
		"non-sensitive vendor NMDC commands remain inspectable");

	// UDP is a transport rather than a negotiated wire family. These cases
	// exercise both sides of the detector: complete framing recognizes current
	// and future commands, while prefixes and malformed headers stay Unknown.
	const auto udpAdc = analyze("UDP",
		"URES " + adcCid + " FNfile.txt SI1 SL1 TOtoken");
	expect(udpAdc.family == "ADC" && udpAdc.command == "URES" &&
		udpAdc.status == Status::Valid,
		"complete ADC UDP framing is detected without a transport family label");
	const auto udpUnknownAdcAction = analyze("UDP",
		"UXYZ " + adcCid + " AAvalue");
	expect(udpUnknownAdcAction.family == "ADC" &&
		!udpUnknownAdcAction.known &&
		udpUnknownAdcAction.status == Status::Warning,
		"structurally valid future ADC UDP actions are not missed");
	const auto framedUnknownAdcAction = analyze("UDP", "UXYZ ABCD\n");
	expect(framedUnknownAdcAction.family == "ADC" &&
		!framedUnknownAdcAction.known,
		"ADC framing preserves future actions with nonstandard CID lengths");

	const auto udpNmdc = analyze("UDP",
		"$Search 127.0.0.1:412 F?F?0?1?protocol|");
	expect(udpNmdc.family == "NMDC" && udpNmdc.command == "$Search",
		"complete NMDC UDP framing is detected");
	const auto udpStrippedNmdc = analyze("UDP",
		"$Search 127.0.0.1:412 F?F?0?1?protocol");
	expect(udpStrippedNmdc.family == "NMDC" &&
		udpStrippedNmdc.command == "$Search",
		"known NMDC datagrams survive host-stripped frame delimiters");
	const auto udpUnknownNmdcCommand = analyze("UDP",
		"$Vendor-Datagram alpha beta|");
	expect(udpUnknownNmdcCommand.family == "NMDC" &&
		!udpUnknownNmdcCommand.known &&
		udpUnknownNmdcCommand.status == Status::Warning,
		"framed future NMDC commands are not missed");
	const auto udpNmdcChat = analyze("UDP", "<nick> hello|");
	expect(udpNmdcChat.family == "NMDC" &&
		udpNmdcChat.command == "Chat",
		"complete NMDC public-chat framing is detected");

	const auto arbitraryUdp = analyze("UDP", "arbitrary application bytes");
	const auto prefixOnlyNmdc = analyze("UDP", "$Vendor-Datagram alpha beta");
	const auto tcpShapedAdc = analyze("UDP", "BXYZ ABCD AAvalue");
	const auto malformedUdpAdc = analyze("UDP", "UXYZ invalid-cid AAvalue");
	const auto incidentalAdcShape = analyze("UDP", "USER ALICE");
	expect(arbitraryUdp.family == "Unknown" && !arbitraryUdp.known &&
		arbitraryUdp.routing == "UDP" &&
		arbitraryUdp.status == Status::Warning &&
		prefixOnlyNmdc.family == "Unknown" &&
		tcpShapedAdc.family == "Unknown" &&
		malformedUdpAdc.family == "Unknown" &&
		incidentalAdcShape.family == "Unknown",
		"ambiguous or malformed datagrams are not falsely labeled ADC or NMDC");

	const auto unknownTransportNmdcShape = analyze("Unknown",
		"$Search 127.0.0.1:412 F?F?0?1?protocol|");
	expect(unknownTransportNmdcShape.family == "Unknown" &&
		!unknownTransportNmdcShape.known &&
		unknownTransportNmdcShape.command == "Unknown",
		"unknown host protocols remain opaque instead of being content-sniffed");
	const std::string unknownTransportSecret = "UNKNOWN_TRANSPORT_SECRET";
	const auto unknownTransportCredential = analyze("Unknown",
		"$MyPass " + unknownTransportSecret + "|");
	const std::string ambiguousUdpSecret = "AMBIGUOUS_UDP_SECRET";
	const auto ambiguousUdpCredential = analyze("UDP",
		"$VendorAuth " + ambiguousUdpSecret);
	expect(unknownTransportCredential.family == "Unknown" &&
		unknownTransportCredential.sensitive &&
		!containsSecret(unknownTransportCredential, unknownTransportSecret) &&
		ambiguousUdpCredential.family == "Unknown" &&
		ambiguousUdpCredential.sensitive &&
		!containsSecret(ambiguousUdpCredential, ambiguousUdpSecret),
		"defensive credential redaction does not require a family guess");

	{
		const std::string lowerSecret = "LOWERCASE_MYPASS_SECRET";
		const auto lowerCase = analyze("NMDC", "$mypass " + lowerSecret + "|");
		const auto mixedCase = analyze("NMDC", "$MYPASS " + lowerSecret + "|");
		expect(!containsSecret(lowerCase, lowerSecret) &&
				!containsSecret(mixedCase, lowerSecret) &&
				lowerCase.sensitive && mixedCase.sensitive,
			"password commands are redacted whatever their letter case");
		const std::string namedFamilySecret = "NAMED_FAMILY_SECRET";
		const auto namedFamily = analyze("Gopher",
			"$MyPass " + namedFamilySecret + "|\nHPAS " + namedFamilySecret);
		expect(namedFamily.family == "Gopher" && namedFamily.sensitive &&
				!containsSecret(namedFamily, namedFamilySecret),
			"a named opaque protocol family is still masked for credential shapes");
	}

	{
		// Valid UTF-8 that breaks lines or reorders text must not reach the UI.
		const std::string hostile = "<mallory> one\xE2\x80\xA9Validation: Valid"
			"\xC2\x85" "two\xE2\x80\xA8" "three\xE2\x80\xAE" "devil\xE2\x81\xA6" "x\xD8\x9C";
		const auto hostileChat = analyze("NMDC", hostile + "|");
		const auto details = protocol_analyzer::formatDetails(hostileChat);
		const auto contains = [](const std::string& haystack, const std::string& needle) {
			return haystack.find(needle) != std::string::npos;
		};
		expect(!contains(hostileChat.safeMessage, "\xE2\x80\xA9") &&
				!contains(hostileChat.safeMessage, "\xC2\x85") &&
				!contains(hostileChat.safeMessage, "\xE2\x80\xA8") &&
				!contains(hostileChat.safeMessage, "\xE2\x80\xAE") &&
				!contains(hostileChat.safeMessage, "\xE2\x81\xA6") &&
				!contains(hostileChat.safeMessage, "\xD8\x9C") &&
				contains(hostileChat.safeMessage, "\\u2029") &&
				contains(hostileChat.safeMessage, "\\u0085") &&
				contains(hostileChat.safeMessage, "\\u202E"),
			"line, paragraph and bidi control characters are escaped in the message");
		expect(!contains(details, "\xE2\x80\xA9") && !contains(details, "\xC2\x85") &&
				!contains(details, "\xE2\x80\xAE") && !contains(details, "\xE2\x81\xA6"),
			"they are escaped in the decoded details as well");
		const auto ordinary = analyze("NMDC",
			"<alice> caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC \xE2\x82\xAC \xF0\x9F\x99\x82|");
		expect(contains(ordinary.safeMessage, "caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC \xE2\x82\xAC \xF0\x9F\x99\x82"),
			"ordinary accented, CJK, currency and emoji text is left as it is");
	}

	{
		// The catalog loader enforces its size limit on what it reads, not on a
		// size it looked up earlier.
		namespace fs = std::filesystem;
		const auto directory = fs::temp_directory_path() /
			("pa-catalog-test-" + std::to_string(
				std::chrono::steady_clock::now().time_since_epoch().count()));
		std::error_code ignored;
		fs::create_directories(directory, ignored);
		const auto oversized = directory / "oversized.xml";
		{
			std::ofstream out(oversized, std::ios::binary);
			out << "<?xml version=\"1.0\"?><protocol-definitions>";
			out << std::string(1024U * 1024U + 16U, ' ');
			out << "</protocol-definitions>";
		}
		const auto tooBig = protocol_analyzer::loadProtocolDefinitions(oversized, "en");
		expect(!tooBig.loaded && tooBig.error.find("1 MiB") != std::string::npos,
			"an oversized XML catalog file is refused");
		const auto missing = protocol_analyzer::loadProtocolDefinitions(
			directory / "absent.xml", "en");
		expect(!missing.loaded && !missing.error.empty(),
			"a missing XML catalog file is reported, not thrown");
		fs::remove_all(directory, ignored);
	}

	const std::string utf8Name = "Jos\xC3\xA9";
	const auto validUtf8 = analyze("ADC", "IINF NI" + utf8Name);
	expect(fieldValue(validUtf8, "NI") == utf8Name &&
		validUtf8.safeMessage.find(utf8Name) != std::string::npos &&
		isValidUtf8(protocol_analyzer::formatDetails(validUtf8)),
		"valid UTF-8 text is preserved through analyzer sanitization");
	std::string invalidUtf8 = "IINF NIbad";
	invalidUtf8.push_back(static_cast<char>(0xc3));
	invalidUtf8.push_back('(');
	invalidUtf8.push_back(static_cast<char>(0xff));
	const auto escapedInvalidUtf8 = analyze("ADC", invalidUtf8);
	const auto escapedInvalidDetails =
		protocol_analyzer::formatDetails(escapedInvalidUtf8);
	expect(escapedInvalidUtf8.safeMessage.find("\\xC3(\\xFF") !=
			std::string::npos &&
		fieldValue(escapedInvalidUtf8, "NI").find("\\xC3(\\xFF") !=
			std::string::npos &&
		isValidUtf8(escapedInvalidUtf8.safeMessage) &&
		isValidUtf8(escapedInvalidDetails),
		"invalid UTF-8 bytes are hex-escaped before reaching inspector text");
	std::string rawBinary;
	rawBinary.push_back(static_cast<char>(0x0b));
	rawBinary.push_back(static_cast<char>(0x19));
	rawBinary.push_back(static_cast<char>(0xff));
	rawBinary.push_back('X');
	rawBinary.push_back(static_cast<char>(0x0c));
	const auto uncorrelatedBinary = analyze("ADC", rawBinary);
	expect(uncorrelatedBinary.safeMessage == "\\x0B\\x19\\xFFX\\x0C" &&
		isValidUtf8(uncorrelatedBinary.safeMessage) &&
		isValidUtf8(protocol_analyzer::formatDetails(uncorrelatedBinary)),
		"uncorrelated raw binary is display-safe when BLOM state is unavailable");
	protocol_analyzer::Result boundaryUtf8;
	boundaryUtf8.family = "ADC";
	boundaryUtf8.command = "BLOM-DATA";
	boundaryUtf8.action = boundaryUtf8.command;
	boundaryUtf8.name = "Boundary test";
	boundaryUtf8.category = "Transfer";
	boundaryUtf8.routing = "Binary";
	for(size_t i = 0; i < 40000; ++i) {
		boundaryUtf8.safeMessage += "\xC3\xA9";
	}
	expect(isValidUtf8(protocol_analyzer::formatDetails(boundaryUtf8)),
		"bounded inspector output never truncates inside a UTF-8 sequence");

	// The bounded writer stops on a UTF-8 boundary, so the inspector can finish
	// short of its byte cap with content still dropped. The truncation marker
	// has to appear for both parities of the prefix length, not only when the
	// output lands exactly on the cap.
	for(size_t pad = 0; pad < 2; ++pad) {
		protocol_analyzer::Result overflowing;
		overflowing.family = "ADC";
		overflowing.command = "BLOM-DATA";
		overflowing.action = overflowing.command;
		overflowing.name = "Boundary test" + std::string(pad, 'x');
		overflowing.category = "Transfer";
		overflowing.routing = "Binary";
		for(size_t i = 0; i < 40000; ++i) {
			overflowing.safeMessage += "\xC3\xA9";
		}
		const auto rendered = protocol_analyzer::formatDetails(overflowing);
		expect(isValidUtf8(rendered) && rendered.size() <= 32 * 1024 + 64 &&
			rendered.find("[Inspector output truncated at safety limit]") !=
				std::string::npos,
			pad == 0 ?
				"inspector reports truncation when it stops on a UTF-8 boundary" :
				"inspector reports truncation at the opposite prefix parity");
	}
	protocol_analyzer::Result fitting;
	fitting.family = "ADC";
	fitting.command = "IINF";
	fitting.action = "INF";
	fitting.name = "Fits";
	fitting.category = "Identity";
	fitting.routing = "From hub";
	fitting.safeMessage = "IINF NIshort";
	expect(protocol_analyzer::formatDetails(fitting).find("truncated") ==
		std::string::npos,
		"inspector output that fits is not marked as truncated");

	std::string oversized(80 * 1024, 'A');
	oversized.replace(0, 4, "IINF");
	const auto bounded = analyze("ADC", oversized);
	expect(bounded.safeMessage.size() <= 64 * 1024 + 1024 &&
		bounded.status == Status::Invalid,
		"oversized analyzer input is bounded and marked invalid");
	expect(protocol_analyzer::formatDetails(bounded).size() <= 32 * 1024 + 64,
		"inspector rendering is bounded");

	// A pattern the CRT does not know terminates the host under the UCRT, so
	// every user pattern is screened before it can reach _tcsftime.
	{
		using protocol_analyzer::DEFAULT_TIMESTAMP_FORMAT;
		using protocol_analyzer::hasSupportedTimestampSpecifiers;
		using protocol_analyzer::normalizeTimestampFormat;
		const std::string fallback = DEFAULT_TIMESTAMP_FORMAT;
		expect(normalizeTimestampFormat("") == fallback,
			"an empty timestamp pattern selects the default");
		expect(normalizeTimestampFormat("[%Y-%m-%d %H:%M:%S]") == fallback &&
			hasSupportedTimestampSpecifiers("%a %A %b %B %c %d %H %I %j %m %M %p %S %U %w %W %x %X %y %Y %z %Z %% %#d"),
			"the default pattern and every direct conversion are accepted");
		expect(normalizeTimestampFormat("%D") == "%m/%d/%y" &&
			normalizeTimestampFormat("%F %T") == "%Y-%m-%d %H:%M:%S" &&
			normalizeTimestampFormat("%R") == "%H:%M" &&
			normalizeTimestampFormat("%r") == "%I:%M:%S %p" &&
			normalizeTimestampFormat("%e") == "%#d" &&
			normalizeTimestampFormat("%h") == "%b",
			"C99 shorthands are expanded into conversions every CRT implements");
		expect(normalizeTimestampFormat("100%%D") == "100%%D",
			"an escaped percent sign is not mistaken for a %D shorthand");
		for(const char* bad : { "%", "100%", "%Q", "%E", "%Ey", "%Od", "%#", "%#%",
			"%#T", "%n", "%t", "%C", "%g", "%G", "%u", "%V", "%k", "%-d", "%_d",
			"%5Y", "[%Y-%m-%d %" })
		{
			expect(!hasSupportedTimestampSpecifiers(bad) &&
				normalizeTimestampFormat(bad) == fallback,
				(std::string("unsupported timestamp pattern falls back safely: ") +
					bad).c_str());
		}
		expect(normalizeTimestampFormat("\xC3\x28 %Y") == fallback &&
			normalizeTimestampFormat("\xE2\x82") == fallback,
			"timestamp patterns that are not valid UTF-8 select the default");
		expect(normalizeTimestampFormat("\xE2\x82\xAC %Y") == "\xE2\x82\xAC %Y",
			"non-ASCII literal text is preserved in a timestamp pattern");
		// 63 literal characters followed by "%Y": the limit would cut the pattern
		// between '%' and 'Y', which must not leave a stranded '%'.
		const std::string cutThroughSpecifier = std::string(63, 'x') + "%Y";
		expect(normalizeTimestampFormat(cutThroughSpecifier) == fallback,
			"limiting the pattern length never leaves a half specifier");
		const std::string longLiteral(200, 'x');
		expect(normalizeTimestampFormat(longLiteral) == std::string(64, 'x'),
			"over-long literal timestamp patterns are limited to 64 characters");
		std::string euros;
		for(size_t i = 0; i < 100; ++i) {
			euros += "\xE2\x82\xAC";
		}
		const auto limitedEuros = normalizeTimestampFormat(euros);
		expect(limitedEuros.size() == 64 * 3 && isValidUtf8(limitedEuros),
			"the pattern limit counts characters and never splits UTF-8");
	}

	// Case-insensitive protocol names must not follow the process C locale: the
	// decoder runs inside a host process whose locale the plugin does not own,
	// and CRTs that fold 'I' to a dotless i (or fold Latin-1 letters) would
	// make a feature such as MiniSlots stop matching. This runs against the
	// compiled tables, so the XML catalog is detached for the duration.
	{
		protocol_analyzer::resetProtocolDefinitions();
		const char* const turkishLocales[] = {
			"Turkish", "Turkish_Turkey.1254", "tr_TR.UTF-8", "tr_TR",
			"German_Germany.1252"
		};
		const std::string previousLocale = [] {
			const char* current = std::setlocale(LC_CTYPE, nullptr);
			return std::string(current ? current : "C");
		}();
		const char* applied = nullptr;
		for(const auto name : turkishLocales) {
			if(std::setlocale(LC_CTYPE, name)) {
				applied = name;
				break;
			}
		}
		const auto upperMini = analyze("NMDC", "$Supports MINISLOTS|");
		const auto mixedMini = analyze("NMDC", "$Supports miniSlots|");
		std::setlocale(LC_CTYPE, previousLocale.c_str());
		expect(fieldName(upperMini, "feature").find("mini slots") !=
				std::string::npos &&
			fieldName(mixedMini, "feature").find("mini slots") !=
				std::string::npos,
			applied ?
				"NMDC feature names match case-insensitively under a Turkish C locale" :
				"NMDC feature names match case-insensitively (Turkish locale unavailable)");
		const auto reloaded = protocol_analyzer::loadProtocolDefinitions(
			bundledPath, "en-US");
		expect(reloaded.loaded,
			"bundled catalog reloads after the locale-independence test");
	}

	{
		// ---- text conversion -------------------------------------------------
		using protocol_analyzer::findCharset;
		using protocol_analyzer::convertToUtf8;
		using protocol_analyzer::sanitizeDisplayText;
		using protocol_analyzer::truncateUtf8;

		const std::string euro = "\xE2\x82\xAC";
#ifdef _WIN32
		using protocol_analyzer::utf8ToWide;
		using protocol_analyzer::wideToUtf8;
		expect(utf8ToWide("h\xC3\xA9llo " + euro) == L"h\u00e9llo \u20ac",
			"utf8ToWide decodes accented text and the euro sign");
		expect(wideToUtf8(L"h\u00e9llo \u20ac") == "h\xC3\xA9llo " + euro,
			"wideToUtf8 encodes accented text and the euro sign");
		expect(utf8ToWide("\xFF") == L"\uFFFD",
			"utf8ToWide turns a malformed byte into U+FFFD");
		expect(wideToUtf8(std::wstring(1, static_cast<wchar_t>(0xD800))) ==
				"\xEF\xBF\xBD",
			"wideToUtf8 turns an unpaired surrogate into U+FFFD");
		expect(utf8ToWide("").empty() && wideToUtf8(L"").empty(),
			"empty text converts to empty text");
#endif

		expect(convertToUtf8("caf\xE9", "windows-1252") == "caf\xC3\xA9",
			"windows-1252 bytes convert to UTF-8");
		expect(convertToUtf8("caf\xE9", "CP1252") == "caf\xC3\xA9" &&
				convertToUtf8("caf\xE9", "Windows_1252") == "caf\xC3\xA9",
			"charset labels ignore case and separators");
		expect(convertToUtf8("\xCF\xF0", "windows-1251") ==
				"\xD0\x9F\xD1\x80",
			"windows-1251 bytes convert to Cyrillic UTF-8");
		expect(convertToUtf8("\xF0", "KOI8-R") == "\xD0\x9F",
			"KOI8-R bytes convert to Cyrillic UTF-8");
		expect(convertToUtf8("\xFF\xFE", "utf-8") == "\xFF\xFE" &&
				convertToUtf8("\xFF", "") == "\xFF" &&
				convertToUtf8("\xFF", "UTF8") == "\xFF",
			"UTF-8 and empty charsets pass bytes through for the analyzer to flag");
		bool recognized = true;
		expect(convertToUtf8("\xE9", "x-weird", &recognized) == "\xC3\xA9" &&
				!recognized,
			"an unknown charset decodes as ISO-8859-1 and is reported as unknown");
		recognized = false;
		convertToUtf8("a", "windows-1250", &recognized);
		expect(recognized, "a known charset is reported as recognized");
		expect(findCharset("Windows_1252") == std::string("CP1252") &&
				!findCharset("bogus") && !findCharset(""),
			"findCharset knows the usual labels and rejects the rest");
		expect(convertToUtf8("", "windows-1252").empty(),
			"empty bytes convert to empty text");

		expect(sanitizeDisplayText("a\r\nb", 64) == "a??b",
			"display text replaces line breaks");
		expect(sanitizeDisplayText(std::string("a\0b", 3), 64) == "a?b",
			"display text replaces NUL");
		expect(sanitizeDisplayText("x\xE2\x80\xAE" "y", 64) == "x?y" &&
				sanitizeDisplayText("x\xE2\x81\xA6y", 64) == "x?y" &&
				sanitizeDisplayText("x\xE2\x80\x8Fy", 64) == "x?y",
			"display text replaces bidirectional override characters");
		expect(sanitizeDisplayText("x\xC2\x85y", 64) == "x?y",
			"display text replaces C1 controls");
		expect(sanitizeDisplayText("\xFF", 64) == "\xEF\xBF\xBD" &&
				sanitizeDisplayText("\xC0\x80", 64) == "\xEF\xBF\xBD\xEF\xBF\xBD" &&
				sanitizeDisplayText("\xED\xA0\x80", 64) ==
					"\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD",
			"display text replaces malformed, overlong and surrogate sequences");
		expect(sanitizeDisplayText(euro + euro, 4) == euro &&
				sanitizeDisplayText(euro, 2).empty() &&
				sanitizeDisplayText("abc", 0).empty(),
			"display text never exceeds its byte limit or splits a character");
		expect(sanitizeDisplayText("caf\xC3\xA9 \xE2\x82\xAC", 64) ==
				"caf\xC3\xA9 \xE2\x82\xAC",
			"display text keeps ordinary non-ASCII text");

		std::string cut = "a" + euro + "b";
		expect(truncateUtf8(cut, 2) && cut == "a",
			"truncateUtf8 backs up to a character boundary");
		cut = "a" + euro + "b";
		expect(truncateUtf8(cut, 4) && cut == "a" + euro,
			"truncateUtf8 keeps a character that fits exactly");
		cut = "abc";
		expect(!truncateUtf8(cut, 3) && cut == "abc",
			"truncateUtf8 leaves text that already fits");
	}

	{
		// ---- DCAPI2 network event -> capture ---------------------------------
		using protocol_analyzer::CaptureEvent;
		using protocol_analyzer::buildCaptureEvent;
		struct FakeNames final : protocol_analyzer::PeerNames {
			std::string hubLabel(dcapi2_id hub) override {
				return hubText.empty() ? "Hub <hub" + std::to_string(hub) + ">" : hubText;
			}
			std::string peerLabel(dcapi2_id peer) override {
				return "User peer" + std::to_string(peer);
			}
			std::string hubText;
		};
		FakeNames names;
		const auto makeEvent = [](const std::string& payload, int32_t channel,
			int32_t protocol, uint32_t flags, const std::string& encoding,
			const std::string& ip)
		{
			dcapi2_net_event event {};
			event.size = sizeof(event);
			event.flags = flags;
			event.channel = channel;
			event.protocol = protocol;
			event.hub = 5;
			event.peer = 9;
			event.port = 411;
			event.original_len = payload.size();
			event.ip = { ip.data(), ip.size() };
			event.encoding = { encoding.data(), encoding.size() };
			event.payload = { reinterpret_cast<const uint8_t*>(payload.data()),
				payload.size() };
			return event;
		};

		{
			const std::string line = "BINF AAAA NIalice";
			const std::string encoding = "utf-8";
			const std::string ip = "1.2.3.4";
			CaptureEvent out;
			const auto event = makeEvent(line, DCAPI2_NET_HUB, DCAPI2_PROTO_ADC,
				0, encoding, ip);
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN, event, names, out) &&
					!out.sending && out.protocol == "ADC" &&
					out.peer == "Hub <hub5>" && out.hub == 5 && out.message == line &&
					out.ip == "1.2.3.4" && out.port == 411 &&
					out.originalBytes == line.size() && !out.binary &&
					!out.truncated && !out.redacted && !out.tls,
				"a hub line becomes an incoming ADC capture");
			expect(buildCaptureEvent(DCAPI2_EV_NET_PEER_OUT,
					makeEvent(line, DCAPI2_NET_PEER, DCAPI2_PROTO_ADC, 0,
						encoding, ip), names, out) &&
					out.sending && out.peer == "User peer9" && out.hub == 0,
				"a peer line sent by the host is outgoing, named by its peer, and has no hub");
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN,
					makeEvent(line, DCAPI2_NET_HUB, DCAPI2_PROTO_ADC,
						DCAPI2_NETF_OUT, encoding, ip), names, out) && out.sending,
				"the OUT flag also marks a capture as outgoing");
		}
		{
			const std::string encoding = "windows-1252";
			const std::string ip = "5.6.7.8";
			CaptureEvent out;
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN,
					makeEvent("$Chat <n> caf\xE9", DCAPI2_NET_HUB, DCAPI2_PROTO_NMDC,
						0, encoding, ip), names, out) &&
					out.protocol == "NMDC" && out.message == "$Chat <n> caf\xC3\xA9",
				"an NMDC line in the hub's charset is converted to UTF-8");
		}
		{
			const std::string encoding = "utf-8";
			const std::string ip = "9.9.9.9";
			CaptureEvent out;
			expect(buildCaptureEvent(DCAPI2_EV_NET_UDP_IN,
					makeEvent("$SR x", DCAPI2_NET_UDP, DCAPI2_PROTO_NMDC, 0,
						encoding, ip), names, out) &&
					out.protocol == "UDP" && out.peer == "UDP datagram" && out.hub == 0,
				"a datagram keeps the UDP transport label and has no peer name or hub");
		}
		{
			const std::string encoding = "utf-8";
			const std::string ip = "9.9.9.9";
			CaptureEvent out;
			const std::string line = "$MyPass *";
			auto event = makeEvent(line, DCAPI2_NET_HUB, DCAPI2_PROTO_NMDC,
				DCAPI2_NETF_REDACTED | DCAPI2_NETF_TLS | DCAPI2_NETF_TRUNCATED,
				encoding, ip);
			event.original_len = 100000;
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_OUT, event, names, out) &&
					out.redacted && out.tls && out.truncated &&
					out.originalBytes == 100000,
				"redaction, TLS and truncation flags and the original size are kept");
		}
		{
			const std::string encoding = "utf-8";
			const std::string ip = "9.9.9.9";
			const std::string payload("\x00\x01\x02\xFF", 4);
			CaptureEvent out;
			auto event = makeEvent(payload, DCAPI2_NET_PEER, DCAPI2_PROTO_ADC,
				DCAPI2_NETF_BINARY, encoding, ip);
			event.original_len = 92408;
			expect(buildCaptureEvent(DCAPI2_EV_NET_PEER_IN, event, names, out) &&
					out.binary && out.message.empty() && out.originalBytes == 92408,
				"a binary payload keeps only its size");
			event.payload = { nullptr, 0 };
			event.original_len = 0;
			expect(buildCaptureEvent(DCAPI2_EV_NET_PEER_IN, event, names, out) &&
					out.binary && out.originalBytes == 0,
				"an empty binary payload is still recorded");

			// A Bloom filter leaves the host on the hub connection, flagged binary.
			auto filter = makeEvent(payload, DCAPI2_NET_HUB, DCAPI2_PROTO_ADC,
				DCAPI2_NETF_BINARY | DCAPI2_NETF_OUT, encoding, ip);
			filter.original_len = 92408;
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_OUT, filter, names, out) &&
					out.binary && out.sending && out.hub == 5 &&
					out.protocol == "ADC" && out.message.empty() &&
					out.originalBytes == 92408,
				"a binary payload on a hub connection keeps its direction, size and hub");
		}
		{
			// NoxDC++ calls each datagram with a control character in it binary, and a search result of NMDC always has some.
			const std::string encoding = "1251 (ANSI - Cyrillic)";
			const std::string ip = "9.9.9.9";
			const std::string found = "$SR Ivan dir\\\xF4.bin\x05" "1234 2/3\x05TTH:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFA (127.0.0.1:411)|";
			CaptureEvent out;
			expect(buildCaptureEvent(DCAPI2_EV_NET_UDP_IN,
					makeEvent(found, DCAPI2_NET_UDP, DCAPI2_PROTO_NMDC, DCAPI2_NETF_BINARY, encoding, ip), names, out) &&
					!out.binary && out.message.find("dir\\\xD1\x84.bin\x05") != std::string::npos,
				"a search result in a datagram is text, whatever the host calls it");
			const auto result = analyze("UDP", out.message);
			expect(result.command == "$SR" && result.status == protocol_analyzer::Status::Valid &&
					result.safeMessage.find('\x05') == std::string::npos,
				"and is analyzed as one");
			const auto isBinary = [&](const std::string& payload, int32_t channel) {
				return buildCaptureEvent(channel == DCAPI2_NET_UDP ? DCAPI2_EV_NET_UDP_IN : DCAPI2_EV_NET_PEER_IN,
					makeEvent(payload, channel, DCAPI2_PROTO_NMDC, DCAPI2_NETF_BINARY, encoding, ip), names, out) && out.binary && out.message.empty();
			};
			expect(isBinary(found + '\x01', DCAPI2_NET_UDP) && isBinary(found + std::string(1, '\0'), DCAPI2_NET_UDP) &&
					isBinary("$SRx\x05", DCAPI2_NET_UDP) && isBinary("$S", DCAPI2_NET_UDP) && isBinary("", DCAPI2_NET_UDP) &&
					isBinary("\x05$SR a", DCAPI2_NET_UDP) && isBinary(found, DCAPI2_NET_PEER),
				"no other binary payload is");
		}
		{
			const std::string encoding = "utf-8";
			const std::string ip = "9.9.9.9";
			CaptureEvent out;
			out.port = 77;
			expect(!buildCaptureEvent(DCAPI2_EV_NET_UDP_IN,
					makeEvent("", DCAPI2_NET_UDP, DCAPI2_PROTO_ADC, 0, encoding, ip),
					names, out) && out.port == 77,
				"an empty datagram is not recorded and leaves the output alone");
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN,
					makeEvent("", DCAPI2_NET_HUB, DCAPI2_PROTO_NMDC, 0, encoding, ip),
					names, out) && out.message.empty() && out.port == 411 &&
					analyze("NMDC", out.message).command == "KEEPALIVE",
				"an empty hub line is recorded as a keep-alive");
			expect(!buildCaptureEvent(DCAPI2_EV_CHAT_IN,
					makeEvent("x", DCAPI2_NET_HUB, DCAPI2_PROTO_ADC, 0, encoding, ip),
					names, out),
				"a non-network event is not recorded");
			const std::string line = "x";
			auto shortEvent = makeEvent(line, DCAPI2_NET_HUB, DCAPI2_PROTO_ADC, 0,
				encoding, ip);
			shortEvent.size = 16;
			expect(!buildCaptureEvent(DCAPI2_EV_NET_HUB_IN, shortEvent, names, out),
				"an event struct too small to hold a payload is rejected");
		}
		{
			const std::string encoding = "utf-8";
			const std::string ip = "9.9.9.9";
			CaptureEvent out;
			const std::string huge(70000, 'a');
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN,
					makeEvent(huge, DCAPI2_NET_HUB, DCAPI2_PROTO_ADC, 0, encoding, ip),
					names, out) &&
					out.message.size() == protocol_analyzer::MAX_CAPTURE_MESSAGE_BYTES &&
					out.truncated && out.originalBytes == 70000,
				"a payload over the capture limit is cut and marked truncated");
			std::string wide;
			for(int i = 0; i < 40000; ++i) {
				wide += "\xE4";
			}
			CaptureEvent latin;
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN,
					makeEvent(wide, DCAPI2_NET_HUB, DCAPI2_PROTO_NMDC, 0,
						"windows-1252", ip), names, latin) &&
					latin.message.size() <= protocol_analyzer::MAX_CAPTURE_MESSAGE_BYTES &&
					isValidUtf8(latin.message) && latin.truncated,
				"charset expansion past the capture limit is cut on a character boundary");
		}
		{
			const std::string encoding = "utf-8";
			const std::string ip = "1.2.3.4\r\nPeer: forged";
			names.hubText = "Hub <a\r\nb\xE2\x80\xAE>";
			CaptureEvent out;
			expect(buildCaptureEvent(DCAPI2_EV_NET_HUB_IN,
					makeEvent("BINF AAAA", DCAPI2_NET_HUB, DCAPI2_PROTO_ADC, 0,
						encoding, ip), names, out) &&
					out.peer == "Hub <a??b?>" &&
					out.ip.find('\n') == std::string::npos &&
					out.ip.find('\r') == std::string::npos,
				"hostile peer names and addresses cannot break table rows or the inspector");
			names.hubText.clear();
		}

		const auto binary = protocol_analyzer::analyzeBinaryTransfer("ADC", 1234);
		expect(binary.binaryPayload && binary.command == "BINARY-DATA" &&
				binary.family == "ADC" && fieldValue(binary, "size") == "1234" &&
				binary.safeMessage == "<1234-byte binary payload omitted>" &&
				protocol_analyzer::formatDetails(binary).find("contents omitted") !=
					std::string::npos,
			"a binary transfer shows its size and never its contents");
		const auto hugeBinary = protocol_analyzer::analyzeBinaryTransfer(
			"", (std::numeric_limits<std::uint64_t>::max)());
		expect(hugeBinary.binaryPayload && hugeBinary.family == "Unknown",
			"a binary transfer of any size analyzes without overflow");
	}

	{
		using protocol_analyzer::resolveWindowsLogPath;
		const std::string data = "C:\\Users\\me\\AppData\\Local\\NoxDC\\plugins\\pa\\data\\";
		expect(resolveWindowsLogPath("", data).ok && resolveWindowsLogPath("", data).path.empty(),
			"an empty log setting turns logging off");
		const auto bare = resolveWindowsLogPath("protocol.log", data);
		expect(bare.ok && bare.path == data + "protocol.log",
			"a bare log file name lives in the plugin's data folder");
		const auto nested = resolveWindowsLogPath("logs/today/x.log", data);
		expect(nested.ok && nested.path == data + "logs\\today\\x.log",
			"a relative log path stays under the plugin's data folder");
		const auto absolute = resolveWindowsLogPath("D:/logs/analyzer.log", data);
		expect(absolute.ok && absolute.path == "D:\\logs\\analyzer.log",
			"an absolute local-drive log path is accepted and normalized");
		expect(resolveWindowsLogPath("d:\\Logs\\caf\xC3\xA9.log", "").ok,
			"an absolute log path needs no data folder, and non-ASCII names are fine");
		expect(!resolveWindowsLogPath("protocol.log", "").ok,
			"a relative log path is refused when the host reports no data folder");

		const char* const refused[] = {
			"\\\\server\\share\\x.log", "//server/share/x.log", "\\\\?\\C:\\x.log",
			"\\\\.\\PhysicalDrive0", "\\x.log", "C:x.log", "C:", "C:\\", "C:\\logs\\",
			"..\\x.log", "logs\\..\\..\\x.log", ".\\x.log", "a\\\\b.log",
			"x.log:stream", "x.log::$DATA", "C:\\a:b.log", "nul", "CON", "con.txt",
			"logs\\NUL.log", "aux.", "COM1", "lpt9.log", "COM\xC2\xB9", "CONOUT$",
			"x.log.", "x.log ", "x*.log", "x?.log", "x|y.log", "x<y>.log", "x\"y.log",
			"x\ny.log"
		};
		bool allRefused = true;
		std::string firstAccepted;
		for(const char* path : refused) {
				const auto result = resolveWindowsLogPath(path, data);
			if(result.ok) {
				allRefused = false;
				if(firstAccepted.empty()) {
					firstAccepted = path;
				}
			}
		}
		if(!firstAccepted.empty()) {
			std::cerr << "log path wrongly accepted: " << firstAccepted << '\n';
		}
		expect(allRefused, "unsafe log paths (UNC, devices, streams, .., drive-relative, "
			"wildcards, control characters) are refused");
		expect(!resolveWindowsLogPath(std::string("x\0y.log", 7), data).ok,
			"a log path with an embedded NUL is refused");
		expect(!resolveWindowsLogPath(std::string(241, 'a'), data).ok &&
				resolveWindowsLogPath(std::string(100, 'a'), data).ok,
			"an over-long log path is refused");
		expect(!resolveWindowsLogPath("bad\xFF.log", data).ok &&
				!resolveWindowsLogPath("bad\xC0\xAF.log", data).ok,
			"a log path that is not valid UTF-8 is refused");
		expect(!resolveWindowsLogPath("x.log", "relative\\dir\\").ok &&
				!resolveWindowsLogPath("x.log", "\\\\server\\share\\").ok,
			"a data folder that is not a local absolute path is not trusted");
		expect(resolveWindowsLogPath("x.log", "C:/data").path == "C:\\data\\x.log",
			"a data folder without a trailing separator is accepted");
	}

	std::mt19937_64 random(0xDCC0FFEEULL);
	const auto started = std::chrono::steady_clock::now();
	bool fuzzBoundsHeld = true;
	const char* const fuzzProtocols[] = { "ADC", "NMDC", "UDP" };
	for(size_t iteration = 0; iteration < 20000; ++iteration) {
		const size_t length = static_cast<size_t>(random() % 2048);
		std::string fuzz(length, '\0');
		for(char& ch : fuzz) {
			ch = static_cast<char>(random() & 0xffU);
		}
		const auto fuzzed = analyze(
			fuzzProtocols[iteration % 3U], fuzz);
		fuzzBoundsHeld = fuzzBoundsHeld && fuzzed.fields.size() <= 64 &&
			fuzzed.warnings.size() <= 16 &&
			fuzzed.safeMessage.size() <= 64 * 1024 + 1024;
		if(!fuzzBoundsHeld) {
			break;
		}
	}
	expect(fuzzBoundsHeld,
		"adversarial ADC, NMDC, and UDP input respects parser allocation limits");
	const auto elapsed = std::chrono::steady_clock::now() - started;
	expect(elapsed < std::chrono::seconds(10),
		"adversarial parser test completes within the performance budget");
}

/** Every charset a hub is likely to name converts on this system, and a byte that means nothing does not cost the rest of the line. */
void charsetTests() {
	using protocol_analyzer::convertToUtf8;
	const char* const labels[] = {
		"windows-1250", "windows-1251", "windows-1252", "windows-1253", "windows-1254", "windows-1255", "windows-1256", "windows-1257",
		"windows-1258", "iso-8859-1", "iso-8859-2", "iso-8859-3", "iso-8859-4", "iso-8859-5", "iso-8859-6", "iso-8859-7", "iso-8859-8",
		"iso-8859-9", "iso-8859-13", "iso-8859-15", "koi8-r", "koi8-u", "cp437", "cp850", "cp852", "cp855", "cp866", "gbk", "gb2312",
		"gb18030", "big5", "shift_jis", "euc-jp", "euc-kr", "tis-620", "us-ascii", "macintosh"
	};
	bool converted = true, valid = true;
	for(const auto* label : labels) {
		bool recognized = false;
		if(convertToUtf8("$Chat <nick> text", label, &recognized) != "$Chat <nick> text" || !recognized) {
			converted = false;
			std::cerr << "charset not converted: " << label << '\n';
		}
		std::string everything;
		for(int byte = 0x20; byte < 0x100; ++byte) {
			everything += static_cast<char>(byte);
		}
		const auto text = convertToUtf8(everything + "~end", label);
		if(!isValidUtf8(text) || text.compare(0, 20, everything, 0, 20) != 0 || text.size() < 20 || text.substr(text.size() - 3) != "end") {
			valid = false;
			std::cerr << "charset gave no usable text: " << label << '\n';
		}
	}
	expect(converted, "every charset of the table is there on this system");
	expect(valid, "a byte without a meaning costs neither the line nor valid UTF-8");
	expect(convertToUtf8("\xC4\xE3\xBA\xC3", "GBK") == "\xE4\xBD\xA0\xE5\xA5\xBD", "GBK converts two bytes to one character");
	expect(convertToUtf8("\x93\xFA\x96\x7B", "Shift_JIS") == "\xE6\x97\xA5\xE6\x9C\xAC", "Shift_JIS converts to Japanese");
	const auto cut = convertToUtf8("ab\xC4", "GBK");
	expect(isValidUtf8(cut) && cut.compare(0, 2, "ab") == 0, "a line that ends within a character keeps what was before it");
	const auto large = convertToUtf8(std::string(200000, '\xE9'), "windows-1252");
	expect(large.size() == 400000 && large.compare(0, 2, "\xC3\xA9") == 0, "a long line converts as a whole");
}

void posixLogPathTests() {
	using protocol_analyzer::resolvePosixLogPath;
	const std::string data = "/home/me/.local/share/noxdc++/Plugins2/pa/data/";
	expect(resolvePosixLogPath("", data).ok && resolvePosixLogPath("", data).path.empty(), "POSIX: an empty setting turns logging off");
	expect(resolvePosixLogPath("protocol.log", data).path == data + "protocol.log", "POSIX: a bare name lives in the data folder");
	expect(resolvePosixLogPath("logs/today/x.log", data).path == data + "logs/today/x.log", "POSIX: a relative path stays below the data folder");
	expect(resolvePosixLogPath("/var/tmp/analyzer.log", "").path == "/var/tmp/analyzer.log", "POSIX: an absolute path needs no data folder");
	expect(resolvePosixLogPath("x.log", "/data").path == "/data/x.log", "POSIX: a data folder without a separator at its end works");
	expect(resolvePosixLogPath("a b\\c:d*.log", data).ok && resolvePosixLogPath("caf\xC3\xA9.log", data).ok, "POSIX: what is special on Windows only is allowed");
	const char* const refused[] = {
		"..", ".", "../x.log", "logs/../../x.log", "./x.log", "a//b.log", "logs/", "/", "//x.log", "/tmp/", "/tmp/../etc/x",
		"~", "~/x.log", "/dev/null", "/dev/tcp/x", "/proc/self/mem", "/sys/kernel/x", "x\ny.log", "x\x7f.log", "bad\xFF.log"
	};
	for(const auto* path : refused) {
		const auto result = resolvePosixLogPath(path, data);
		if(result.ok || result.error.empty()) {
			std::cerr << "log path wrongly accepted: " << path << '\n';
			expect(false, "POSIX: unsafe log paths are refused");
		}
	}
	expect(!resolvePosixLogPath(std::string("x\0y.log", 7), data).ok, "POSIX: an embedded NUL is refused");
	expect(!resolvePosixLogPath("x.log", "").ok && !resolvePosixLogPath("x.log", "relative/dir").ok, "POSIX: a data folder that is not absolute is not trusted");
	expect(resolvePosixLogPath(std::string(255, 'a'), data).ok && !resolvePosixLogPath(std::string(256, 'a'), data).ok, "POSIX: a name has at most 255 bytes");
	std::string deep;
	for(int i = 0; i < 300; ++i) {
		deep += "/abcd";
	}
	expect(!resolvePosixLogPath(deep, data).ok, "POSIX: an overlong path is refused");
}

void timestampTests() {
	using protocol_analyzer::formatTimestamp;
	using protocol_analyzer::normalizeTimestampFormat;
	std::tm parts {};
	parts.tm_year = 126;
	parts.tm_mon = 1;
	parts.tm_mday = 3;
	parts.tm_hour = 4;
	parts.tm_min = 5;
	parts.tm_sec = 6;
	parts.tm_isdst = -1;
	const auto moment = std::chrono::system_clock::from_time_t(std::mktime(&parts));
	const auto format = [&moment](const char* pattern) { return formatTimestamp(moment, normalizeTimestampFormat(pattern)); };
	expect(format("") == "[2026-02-03 04:05:06]", "the default time format");
	expect(format("%F %T") == "2026-02-03 04:05:06" && format("%R") == "04:05" && format("%D") == "02/03/26", "the short forms of C99");
	expect(format("%e") == "3" && format("%#d.%#m.%Y") == "3.2.2026", "the flag for no leading zeros means the same everywhere");
	expect(format("100%% %H") == "100% 04" && format("%%#d") == "%#d", "percent signs are kept");
	expect(format("\xE2\x82\xAC %Y") == "\xE2\x82\xAC 2026", "other characters are kept");
	expect(format("%H%q") == "[2026-02-03 04:05:06]", "a format that is not supported falls back");
	bool allGood = true;
	for(const char conversion : std::string("aAbBcdHIjmMpSUwWxXyYzZ")) {
		for(const char* flag : { "", "#" }) {
			const auto text = formatTimestamp(moment, normalizeTimestampFormat("<" + (std::string("%") + flag) + conversion + ">"));
			allGood = allGood && isValidUtf8(text) && text.size() >= 2 && text.front() == '<' && text.back() == '>';
		}
	}
	expect(allGood, "every conversion that is let through works");
	expect(!formatTimestamp(moment, "%p").empty(), "a time is never empty");
	expect(formatTimestamp(moment, "a\nb").find('\n') == std::string::npos, "a time has no line break");
}

/** A folder for one test, gone afterward. */
struct TemporaryFolder {
	std::filesystem::path path;
	explicit TemporaryFolder(const char* name) : path(std::filesystem::temp_directory_path() / name) {
		std::filesystem::remove_all(path);
		std::filesystem::create_directories(path);
	}
	~TemporaryFolder() {
		std::error_code ignored;
		std::filesystem::remove_all(path, ignored);
	}
	std::string file(const char* name) const {
		auto result = (path / name).u8string();
#ifdef _WIN32
		for(auto& c : result) {
			if(c == '/') {
				c = '\\';
			}
		}
#endif
		return result;
	}
};

std::string readFile(const std::string& path) {
	std::ifstream in(std::filesystem::u8path(path), std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

#ifdef _WIN32
constexpr const char* LOG_START = "\xEF\xBB\xBF";
#else
constexpr const char* LOG_START = "";
#endif

void logFileTests() {
	using protocol_analyzer::appendToLog;
	using protocol_analyzer::escapeForLog;
	namespace fs = std::filesystem;
	const TemporaryFolder folder("dcapi2-test-analyzer-log \xC3\xA9");
	const auto log = folder.file("protocol \xC3\xA9.log");
	expect(appendToLog(log, "one\n").empty() && appendToLog(log, "two\n").empty() && readFile(log) == std::string(LOG_START) + "one\ntwo\n",
		"text is appended to the log, also in a folder with an accent");
	expect(appendToLog("", "x").empty() && appendToLog(log, "").empty(), "no path and no text are nothing to do");
#ifndef _WIN32
	expect((fs::status(log).permissions() & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none, "only the owner can read a new log");
#endif

	// Each new file moves the older ones on by one, and the fourth is the last.
	const std::string half(protocol_analyzer::MAX_LOG_FILE_BYTES / 2 + 1, 'x');
	for(char mark = 'a'; mark <= 'f'; ++mark) {
		expect(appendToLog(log, mark + half).empty(), "a large piece is written");
	}
	const auto markOf = [&log](const char* backup) {
		const auto text = readFile(log + backup);
		const auto skip = std::string(LOG_START).size();
		return text.size() > skip ? text[skip] : '?';
	};
	expect(markOf("") == 'f' && markOf(".1") == 'e' && markOf(".2") == 'd' && markOf(".3") == 'c' && !fs::exists(fs::u8path(log + ".4")),
		"the log is rotated, with three backups");

	expect(!appendToLog(folder.file("missing/x.log"), "x").empty(), "a folder that is not there is reported");
	fs::create_directory(folder.path / "directory");
	expect(!appendToLog(folder.file("directory"), "x").empty(), "a folder is not written to");
	const auto target = folder.file("target.txt"), link = folder.file("link.log");
	std::ofstream(fs::u8path(target)) << "keep";
	std::error_code error;
	fs::create_symlink(fs::u8path(target), fs::u8path(link), error);
	if(!error) {
		expect(!appendToLog(link, "x").empty() && readFile(target) == "keep", "a link is not followed");
		expect(fs::is_symlink(fs::symlink_status(fs::u8path(link))), "and not renamed either");
	}
#ifndef _WIN32
	expect(!appendToLog("/dev/null", "x").empty(), "a device is not written to, whatever its path");
	const auto pipe = folder.file("pipe");
	if(mkfifo(pipe.c_str(), 0600) == 0) {
		expect(!appendToLog(pipe, "x").empty(), "a pipe that nobody reads is refused at once");
	}
#endif
	expect(escapeForLog("a\r\nb\tc\x01\x7f \xC3\xA9") == "a\\r\\nb\\tc\\x01\\x7F \xC3\xA9", "control characters are written out");
}

protocol_analyzer::CaptureEvent makeCapture(const std::string& message, bool sending = false) {
	protocol_analyzer::CaptureEvent event;
	event.sending = sending;
	event.protocol = "ADC";
	event.ip = "10.0.0.1";
	event.port = 411;
	event.peer = "Hub <adc://example>";
	event.hub = 1;
	event.message = message;
	event.originalBytes = message.size();
	return event;
}

void engineTests() {
	using protocol_analyzer::CaptureEngine;
	using namespace std::chrono_literals;
	const auto collect = [](CaptureEngine& engine, std::size_t count) {
		// What came until there are so many messages, or for five seconds.
		CaptureEngine::Batch all;
		const auto until = std::chrono::steady_clock::now() + 5s;
		while(all.messages.size() < count && std::chrono::steady_clock::now() < until) {
			auto batch = engine.take();
			for(auto& message : batch.messages) {
				all.messages.push_back(std::move(message));
			}
			all.dropped = batch.dropped;
			all.evicted = batch.evicted;
			all.logProblem = batch.logProblem;
			std::this_thread::sleep_for(2ms);
		}
		return all;
	};

	{
		CaptureEngine engine;
		std::atomic<int> told { 0 };
		engine.start([&told] { ++told; });
		engine.write(makeCapture("IINF NIhub"));
		engine.write(makeCapture("HPAS secretsecretsecretsecretsecretsecretsecre", true));
		auto binary = makeCapture("\x01\x02", false);
		binary.binary = true;
		binary.originalBytes = 99;
		binary.truncated = binary.redacted = binary.tls = true;
		engine.write(binary);
		const auto until = std::chrono::steady_clock::now() + 5s;
		while(!told && std::chrono::steady_clock::now() < until) {
			std::this_thread::sleep_for(2ms);
		}
		std::this_thread::sleep_for(250ms);
		expect(told == 1, "news is told once until somebody takes it");
		const auto got = collect(engine, 3);
		expect(got.messages.size() == 3 && got.messages[0].number == 0 && got.messages[2].number == 2, "messages come in order, with numbers");
		if(got.messages.size() == 3) {
			const auto& first = got.messages[0];
			expect(first.command == "IINF" && !first.outgoing && first.ip == "10.0.0.1" && first.port == 411 && first.peer == "Hub <adc://example>" &&
				first.validation == "Valid" && first.details.find("IINF") != std::string::npos && !first.timestamp.empty(), "a message has everything the window shows");
			const auto& secret = got.messages[1];
			expect(secret.outgoing && secret.message.find("secret") == std::string::npos && secret.details.find("secret") == std::string::npos &&
				secret.summary.find("secret") == std::string::npos, "a password is hidden in everything that is kept");
			const auto& payload = got.messages[2];
			expect(payload.message.find('\x01') == std::string::npos && payload.message.find("99") != std::string::npos, "of a binary payload only the size is kept");
			expect(payload.note == "truncated by the host (original size 99 bytes); credentials removed by the host "
				"(the plugin does not hold net.tap.credentials); encrypted transport (TLS)", "what the host did to a line is noted");
		}
		engine.write(makeCapture("IINF NIhub"));
		collect(engine, 1);
		expect(told == 2, "and told again after that");

		engine.write(makeCapture("IINF NIold"));
		engine.clear();
		engine.write(makeCapture("IINF NInew"));
		const auto after = collect(engine, 1);
		expect(after.messages.size() == 1 && after.messages[0].number == 0 && after.messages[0].message.find("NInew") != std::string::npos,
			"after clear() nothing from before it arrives, and numbers start again");
		engine.stop();
		engine.write(makeCapture("IINF NIlate"));
		expect(engine.take().messages.empty(), "a stopped engine takes nothing");
	}
	{
		CaptureEngine engine;
		CaptureEngine::Settings settings;
		settings.queueMessages = 64;
		engine.configure(settings);
		for(int i = 0; i < 100; ++i) {
			engine.write(makeCapture("IINF NIhub"));
		}
		engine.addHostDrops(5);
		engine.start({});
		const auto got = collect(engine, 64);
		expect(got.messages.size() == 64 && got.dropped == 41, "what does not fit in the queue is dropped and counted");
		settings.queueMessages = 65536;
		settings.queueBytes = 1024 * 1024;
		engine.configure(settings);
		engine.clear();
		engine.stop();
		CaptureEngine second;
		second.configure(settings);
		for(int i = 0; i < 20; ++i) {
			second.write(makeCapture("IINF DE" + std::string(65536, 'x')));
		}
		second.start({});
		const auto limited = collect(second, 15);
		expect(limited.messages.size() == 15 && limited.dropped == 5, "the memory of the queue is limited as well");
	}
	{
		// Nobody takes anything: the engine keeps as much as the window would.
		CaptureEngine engine;
		CaptureEngine::Settings settings;
		settings.queueMessages = 65536;
		settings.queueBytes = 64 * 1024 * 1024;
		engine.configure(settings);
		for(int i = 0; i < 21000; ++i) {
			engine.write(makeCapture("IINF NIhub"));
		}
		const auto before = std::chrono::steady_clock::now();
		engine.start({});
		CaptureEngine::Batch got;
		while((got.messages.empty() || got.messages.back().number != 20999) && std::chrono::steady_clock::now() < before + 20s) {
			auto batch = engine.take();
			got.messages.insert(got.messages.end(), std::make_move_iterator(batch.messages.begin()), std::make_move_iterator(batch.messages.end()));
			std::this_thread::sleep_for(5ms);
		}
		expect(got.messages.size() == 21000, "a flood arrives whole while somebody takes it");
		std::cout << "analyzed 21000 messages in " << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - before).count() << " ms\n";

		engine.clear();
		for(int i = 0; i < 21000; ++i) {
			engine.write(makeCapture("IINF NIhub"));
		}
		// (Without taking, there is nothing to see from outside. So the end of the thread says when it is done: with a log it empties the queue.)
		const TemporaryFolder folder("dcapi2-test-analyzer-flood");
		settings.logPath = folder.file("flood.log");
		engine.configure(settings);
		engine.stop();
		const auto kept = engine.take();
		expect(kept.messages.size() == 20000 && kept.evicted == 1000 && kept.messages.front().number == 1000,
			"what nobody takes is kept up to the limit, and the oldest go");
	}
	{
		const TemporaryFolder folder("dcapi2-test-analyzer-engine");
		CaptureEngine engine;
		CaptureEngine::Settings settings;
		settings.logPath = folder.file("protocol.log");
		settings.timestampFormat = "T";
		engine.configure(settings);
		for(int i = 0; i < 1000; ++i) {
			engine.write(makeCapture(i == 7 ? "HPAS secretsecretsecretsecretsecretsecretsecre" : "IINF NI" + std::to_string(i), i == 7));
		}
		engine.start({});
		engine.clear();
		engine.stop();
		const auto log = readFile(settings.logPath);
		std::size_t lines = 0;
		for(const char c : log) {
			lines += c == '\n';
		}
		expect(lines == 1000, "what was in the queue is written to the log before the engine ends, and clear() does not cost any of it");
		expect(log.find("secret") == std::string::npos, "no password gets into the log");
		const std::string first = std::string(LOG_START) + "T 0 [In] [ADC] 10.0.0.1:411 (Hub <adc://example>): IINF NI0" + std::string(protocol_analyzer::LOG_LINE_END);
		expect(log.compare(0, first.size(), first) == 0, "the form of a line of the log");

		settings.logPath = folder.file("missing/protocol.log");
		engine.configure(settings);
		engine.start({});
		engine.write(makeCapture("IINF NIhub"));
		const auto bad = collect(engine, 1);
		expect(!bad.logProblem.empty(), "a log that cannot be written is reported");
		settings.logPath.clear();
		engine.configure(settings);
		engine.write(makeCapture("IINF NIhub"));
		expect(collect(engine, 1).logProblem.empty(), "and no longer once it is off");

		settings.logPath = folder.file("missing/protocol.log");
		engine.configure(settings);
		engine.write(makeCapture("IINF NIhub"));
		expect(!collect(engine, 1).logProblem.empty(), "the log has a problem again");
		engine.addHostDrops(1);
		CaptureEngine::Batch after;
		for(const auto until = std::chrono::steady_clock::now() + 5s; after.dropped != 1 && std::chrono::steady_clock::now() < until;) {
			std::this_thread::sleep_for(2ms);
			after = engine.take();
		}
		std::this_thread::sleep_for(250ms);
		expect(after.dropped == 1 && !engine.take().logProblem.empty(), "a loss of messages does not make the log good");
	}
}

/** A hub tells of all its users at once: that is more than the queue takes, and nothing of it may be lost. */
void fullQueueTests() {
	using protocol_analyzer::CaptureEngine;
	using namespace std::chrono_literals;
	using Clock = std::chrono::steady_clock;
	{
		const TemporaryFolder folder("dcapi2-test-analyzer-burst");
		CaptureEngine engine;
		CaptureEngine::Settings settings;
		settings.queueMessages = 64;
		settings.logPath = folder.file("burst.log");
		engine.configure(settings);
		engine.start({});
		const auto started = Clock::now();
		for(int i = 0; i < 15000; ++i) {
			engine.write(makeCapture("BINF AAAB NIuser" + std::to_string(i)));
		}
		const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
		engine.stop();
		const auto got = engine.take();
		expect(got.messages.size() == 15000 && got.dropped == 0 && got.evicted == 0 && got.messages.back().number == 14999,
			"a burst far beyond the queue arrives whole");
		std::cout << "a burst of 15000 through a queue of 64 took " << took.count() << " ms\n";
	}
	{
		// The thread is held up, as by a disk that does not answer.
		std::atomic<bool> held { true };
		std::atomic<int> told { 0 }, cameBack { 0 };
		CaptureEngine engine;
		CaptureEngine::Settings settings;
		settings.queueMessages = 64;
		engine.configure(settings);
		engine.start([&] {
			++told;
			while(held) {
				std::this_thread::sleep_for(1ms);
			}
			++cameBack;
		});
		engine.write(makeCapture("IINF NIhub"));
		for(const auto until = Clock::now() + 5s; told == 0 && Clock::now() < until;) {
			std::this_thread::sleep_for(1ms);
		}
		for(int i = 0; i < 64; ++i) {
			engine.write(makeCapture("IINF NIhub"));
		}
		auto before = Clock::now();
		engine.write(makeCapture("IINF NIhub"));
		const auto first = Clock::now() - before;
		before = Clock::now();
		for(int i = 0; i < 1000; ++i) {
			engine.write(makeCapture("IINF NIhub"));
		}
		const auto others = Clock::now() - before;
		expect(first >= 900ms && first < 3s, "with no room, it waits for some, but not for long");
		expect(others < 900ms, "and waits no second time while nothing moves");
		expect(engine.take().dropped == 1001, "what found no room is counted");

		// Once it goes on, so does the waiting. And who waits is let go at once when the engine stops.
		held = false;
		for(const auto until = Clock::now() + 5s; cameBack < 2 && Clock::now() < until;) {
			std::this_thread::sleep_for(1ms);
		}
		expect(engine.take().messages.size() == 64, "what had found room is there");
		held = true;
		told = 0;
		engine.write(makeCapture("IINF NIhub"));
		for(const auto until = Clock::now() + 5s; told == 0 && Clock::now() < until;) {
			std::this_thread::sleep_for(1ms);
		}
		for(int i = 0; i < 64; ++i) {
			engine.write(makeCapture("IINF NIhub"));
		}
		std::atomic<bool> writing { false };
		Clock::duration waited {};
		std::thread writer([&] {
			writing = true;
			const auto from = Clock::now();
			engine.write(makeCapture("IINF NIhub"));
			waited = Clock::now() - from;
		});
		while(!writing) {
			std::this_thread::sleep_for(1ms);
		}
		std::this_thread::sleep_for(100ms);
		std::thread stopper([&] { engine.stop(); });
		writer.join();
		held = false;
		stopper.join();
		expect(waited >= 50ms && waited < 800ms, "who waits for room is let go when the engine stops");
	}
}

/** The names that the charsets of hubs have in NoxDC++: those of Windows, with the number of the code page in front, and locales. */
void charsetNameTests() {
	using protocol_analyzer::convertToUtf8;
	// (Its whole list.)
	const std::pair<const char*, const char*> names[] = {
		{ "437 (OEM - United States)", "cp437" }, { "720 (Arabic - DOS)", "cp720" }, { "737 (OEM - Greek 437G)", "cp737" },
		{ "775 (OEM - Baltic)", "cp775" }, { "850 (OEM - Multilingual Latin I)", "cp850" }, { "852 (OEM - Latin II)", "cp852" },
		{ "855 (OEM - Cyrillic)", "cp855" }, { "857 (OEM - Turkish)", "cp857" }, { "858 (OEM - Multilingual Latin I + Euro)", "cp858" },
		{ "862 (OEM - Hebrew)", "cp862" }, { "866 (OEM - Russian)", "cp866" }, { "874 (ANSI/OEM - Thai)", "tis-620" },
		{ "932 (ANSI/OEM - Japanese Shift-JIS)", "shift_jis" }, { "936 (ANSI/OEM - Simplified Chinese GBK)", "gbk" },
		{ "949 (ANSI/OEM - Korean)", "euc-kr" }, { "950 (ANSI/OEM - Traditional Chinese Big5)", "big5" },
		{ "1250 (ANSI - Central Europe)", "windows-1250" }, { "1251 (ANSI - Cyrillic)", "windows-1251" }, { "1252 (ANSI - Latin I)", "windows-1252" },
		{ "1253 (ANSI - Greek)", "windows-1253" }, { "1254 (ANSI - Turkish)", "windows-1254" }, { "1255 (ANSI - Hebrew)", "windows-1255" },
		{ "1256 (ANSI - Arabic)", "windows-1256" }, { "1257 (ANSI - Baltic)", "windows-1257" }, { "1258 (ANSI/OEM - Vietnam)", "windows-1258" },
		{ "20866 (Russian - KOI8)", "koi8-r" }, { "21866 (Ukrainian - KOI8-U)", "koi8-u" }, { "28591 (ISO 8859-1 Latin I)", "iso-8859-1" },
		{ "28592 (ISO 8859-2 Central Europe)", "iso-8859-2" }, { "28595 (ISO 8859-5 Cyrillic)", "iso-8859-5" }, { "28597 (ISO 8859-7 Greek)", "iso-8859-7" },
		{ "28599 (ISO 8859-9 Turkish)", "iso-8859-9" }, { "28605 (ISO 8859-15 Latin 9)", "iso-8859-15" }, { "51932 (EUC - Japanese)", "euc-jp" },
		{ "51949 (EUC - Korean)", "euc-kr" }, { "54936 (GB18030 Simplified Chinese)", "gb18030" }, { "51936", "gb2312" }
	};
	const std::string bytes = "$Chat \xC4\xE3\xBA\xC3 \xE0\xE1 end";
	bool right = true;
	for(const auto& [name, label] : names) {
		bool recognized = false, known = false;
		const auto text = convertToUtf8(bytes, name, &recognized);
		if(!recognized || text != convertToUtf8(bytes, label, &known) || !known || !isValidUtf8(text) || text.compare(0, 6, "$Chat ") != 0) {
			right = false;
			std::cerr << "charset name not understood: " << name << '\n';
		}
	}
	expect(right, "every charset that the program offers is known by its name there");

	const std::string privet = "\xCF\xF0\xE8\xE2\xE5\xF2", inUtf8 = "\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82";
	for(const auto* name : { "1251 (ANSI - Cyrillic)", "1251", "Russian_Russia.1251", ".1251", "windows-1251", "CP1251" }) {
		expect(convertToUtf8(privet, name) == inUtf8, "a code page is known by its number");
	}
	for(const auto* name : { "65001 (UTF-8)", "65001", "English_United States.utf8", "English_United States.65001", "en_US.UTF-8", "UTF-8", "utf8", "" }) {
		bool recognized = false;
		expect(convertToUtf8(inUtf8, name, &recognized) == inUtf8 && recognized, "UTF-8 is known by all of its names");
	}
	for(const auto* name : { "1251x", "1251.5", " 1251", "99999", "1", "4294968547", "x.", ".", "a.1251 b", "a.b1251", "(1251)" }) {
		bool recognized = true;
		expect(convertToUtf8("\xE9", name, &recognized) == "\xC3\xA9" && !recognized, "what only looks like a code page is none");
	}
	bool recognized = false;
	expect(convertToUtf8("text", "ANSI_X3.4-1968", &recognized) == "text" && recognized, "the charset of the C locale is ASCII");
}

/** What a stranger sends must not get past the three promises of the decoder: nothing in the result can start a new line or turn the text
around it, a password stays out of every part of it, and whatever was left out is said. */
void hostileLineTests() {
	using protocol_analyzer::Result;
	using protocol_analyzer::analyze;
	const auto everywhere = [](const Result& result) {
		std::string all = result.summary + '\x1f' + result.safeMessage + '\x1f' + result.command + '\x1f' + protocol_analyzer::formatDetails(result);
		for(const auto& field : result.fields) all += '\x1f' + field.value;
		return all;
	};
	const auto timesWarned = [](const Result& result, const std::string& text) {
		return std::count_if(result.warnings.begin(), result.warnings.end(), [&text](const std::string& warning) { return warning.find(text) != std::string::npos; });
	};
	const std::string turn = "\xE2\x80\xAE", lineEnd = "\xE2\x80\xA8";

	for(const auto& line : std::vector<std::string> { "$SetIcon http://x/" + turn + "\n" + lineEnd, "$MyHubURL x\ny" + turn, "$Avatar http://x.org/" + turn + "\na", "$Avatar " + turn + "\n",
		"$SA " + turn + "\n 1.2.3.4:5", "$FILEGET " + turn + "\n", "$FDCXH fdcx1q 1" + turn, "$FILENO x gone", "<a\n" + turn + "> b\n" + lineEnd,
		"$MyINFO $ALL a\nb c" + turn + "$ $A\x01$m" + lineEnd + "$1$", "$FILEDATA x 1" + turn + " 2\n", "$PortTest ip 1" + turn + "\n" })
	{
		const auto result = analyze("NMDC", line + "|");
		expect(result.summary == protocol_analyzer::sanitizeDisplayText(result.summary, 4096), "a summary has nothing in it that can change how a line looks");
	}

	// (As with two lines in a row, of which the second one begins after a space.)
	for(const auto& space : std::vector<std::string> { " ", "\t", "  " }) {
		for(const auto& line : { space + "HPAS secretsecret", space + "HPAS\tsecretsecret" }) {
			expect(everywhere(analyze("ADC", line)).find("secretsecret") == std::string::npos, "an ADC password behind a space stays hidden");
		}
		expect(everywhere(analyze("NMDC", space + "$MyPass secretsecret|")).find("secretsecret") == std::string::npos, "an NMDC password behind a space stays hidden");
	}
	expect(everywhere(analyze("NMDC", "\r\n$MyPass secretsecret|")).find("secretsecret") == std::string::npos, "nor behind the end of a line");
	expect(everywhere(analyze("NMDC", "$MyPass: secretsecret|")).find("secretsecret") == std::string::npos, "nor with a colon");
	expect(analyze("ADC", " HPAS secretsecret").status == protocol_analyzer::Status::Invalid, "the space itself is not valid");
	expect(analyze("ADC", " BINF AAAB NIx").command == "BINF", "what is behind the space is still decoded");

	const std::string large(6000, 'x');
	for(const auto& result : { analyze("ADC", "BMSG AAAB " + large), analyze("ADC", "IINF DE" + large), analyze("NMDC", "<a> " + large + "|"),
		analyze("NMDC", "$Search Hub:a F?T?0?1?" + large + "|"), analyze("NMDC", "$ADCGET file " + large + " 0 -1|") })
	{
		expect(timesWarned(result, "exceeded the display limit") == 1, "a field that is too long to be shown whole says so");
	}

	// 300 unknown escapes, and something else that is wrong after them.
	std::string escapes;
	for(int i = 0; i < 300; ++i) escapes += "\\q";
	const auto noisy = analyze("ADC", "IMSG x" + escapes + " HI1");
	expect(timesWarned(noisy, "unknown escape") == 1, "the same warning is given once");
	expect(timesWarned(noisy, "must carry the hub time") == 1, "and leaves room for the others");
	std::string many = "ISUP";
	for(int i = 0; i < 79; ++i) many += " ADAA" + std::to_string(10 + i);
	expect(timesWarned(analyze("ADC", many), "Additional fields were omitted") == 1, "fields that were left out are told once");

	// A letter of three bytes at every place around the limit.
	for(std::size_t size = 500; size < 520; ++size) {
		const auto result = analyze("NMDC", "$SetTopic|");
		expect(!result.summary.empty(), "every command has a summary");
		const auto chat = analyze("NMDC", "<n> " + std::string(size - 25, 'x') + "\xE2\x82\xAC\xE2\x82\xAC\xE2\x82\xAC|");
		expect(protocol_analyzer::isValidUtf8(chat.summary), "a summary is never cut inside a letter");
	}

	std::string bytes(100, '\x80');
	protocol_analyzer::truncateUtf8(bytes, 50);
	expect(bytes.size() >= 47 && bytes.size() <= 50, "bytes that are no text are not all thrown away when they are cut");
}

} // unnamed namespace

int main(int argc, char** argv) {
	if(argc < 2) {
		std::cerr << "usage: analyzer_units <repository>\n";
		return 2;
	}
	decoderTests(argv[1]);
	hostileLineTests();
	charsetTests();
	charsetNameTests();
	posixLogPathTests();
	timestampTests();
	logFileTests();
	engineTests();
	fullQueueTests();
	std::cout << (failures ? "FAILED" : "ok") << ": " << checks << " checks, " << failures << " failures\n";
	return failures ? 1 : 0;
}
