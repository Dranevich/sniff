/*This source file contains realisations for all functions
previously defined in TCPHeader.h*/

#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include "TCPHeader.h"
#include "IPHeader.h"
#include "Init.h"
#include <iostream>
#include <bitset>
#include <WinSock2.h>
#include <iomanip>
#include <string>

//prints TCP Header as "field=value" string
void printTCPHeader(TCPHeader* hdr) { // needs convertation from Network to Host byte order
	std::cout << std::dec << "Source Port=" << ntohs(hdr->src) << " Destination Port=" << ntohs(hdr->dest) << " Seq_num=" << ntohs(hdr->seq_num) << " Ack_num=" << ntohs(hdr->ack_num)
		<< " data=" << ((hdr->data_offset) >> 4)
		<< " flags=" << (std::bitset<8>(hdr->data_offset))[7] << std::bitset<8>(hdr->flags)
		<< " window size=" << ntohs(hdr->window_size)
		<< " checksum=" << ntohs(hdr->checksum)
		<< " urgent_pointer=" << ntohs(hdr->urgent_pointer) << std::endl;
}

//extract Transport layer headers from IP packet 
CHAR bfr[MAXPACKETSIZE]; //buffer

TCPHeader* extractTCPHeader(IPHeader* iph) {
	CHAR* tmp = (CHAR*)iph; //converts original packet into raw bytes array
	memset(bfr, 0, sizeof(bfr)); //clean the buffer
	//copies the payload, but not the IP header
	for (int i = 0; i < iph->length - (MINIPHEADERLENGTH + ((iph->flgs_offset) & 0x1F)); i++) bfr[i] = tmp[i + MINIPHEADERLENGTH + ((iph->flgs_offset) & 0x1F)];
	TCPHeader *tcp = (TCPHeader*)((unsigned char*)(bfr));
	return tcp;
}

UDPHeader* extractUDPHeader(IPHeader* iph) {
	CHAR* tmp = (CHAR*)iph;
	memset(bfr, 0, sizeof(bfr));
	for (int i = 0; i < iph->length - 20; i++) bfr[i] = tmp[i + 20];
	UDPHeader *udp = (UDPHeader*)((unsigned char*)(bfr));
	return udp;
}

//prints UDP Header as "field=value" string
void printUDPHeader(UDPHeader* hdr) {
	std::cout << "Source Port=" << ntohs(hdr->src) << " Destination Port=" << ntohs(hdr->dest) << " len=" << ntohs(hdr->udp_len) << " Ack_num=" << ntohs(hdr->udp_sum) << std::endl;
}

//UDP setters
void setSrcPort(UDPHeader *hdr, unsigned short val) {
	hdr->src = htons(val);
	std::cout << "\t* Source Port was changed to " << (hdr->src) << std::endl;
}

void setDestPort(UDPHeader *hdr, unsigned short val) {
	hdr->dest = htons(val);
	std::cout << "\t* Destination Port was changed to " << (hdr->dest) << std::endl;
}

void setUDPLen(UDPHeader *hdr, unsigned short val) {
	hdr->udp_len = htons(val);
	std::cout << "\t* UDP Length was changed to " << ntohs(hdr->udp_len) << std::endl;
}

void setUDPSum(UDPHeader *hdr, unsigned short val) {
	hdr->udp_sum = htons(val);
	std::cout << "\t* UDP Checksum was changed to " << ntohs(hdr->udp_sum) << std::endl;
}

//TCP setters
void setSrcPort(TCPHeader *hdr, unsigned short val) {
	hdr->src = htons(val);
	std::cout << "\t* Source Port was changed to " << ntohs(hdr->src) << std::endl;
}

void setDestPort(TCPHeader *hdr, unsigned short val) {
	hdr->dest = htons(val);
	std::cout << "\t* Destination Port was changed to " << ntohs(hdr->dest) << std::endl;
}

void setSeqNum(TCPHeader *hdr, unsigned int val) {
	hdr->seq_num = htons(val);
	std::cout << "\t* Sequence Number was changed to " << ntohs(hdr->seq_num) << std::endl;
}

void setAckNum(TCPHeader *hdr, unsigned int val) {
	hdr->ack_num = htons(val);
	std::cout << "\t* ACK Number was changed to " << ntohs(hdr->ack_num) << std::endl;
}

template <size_t N1, size_t N2 > std::bitset <N1 + N2> cc(const std::bitset <N1>& b1, const std::bitset <N2>& b2) {
	std::string s1 = (b1.to_string());
	std::string s2 = (b2.to_string());
	return std::bitset <N1 + N2>(s1 + s2);
}

void setTCPDataOffset(TCPHeader *hdr, unsigned short data) {
	std::bitset<4> d_o(data);
	std::bitset<4> reserved(0);
	hdr->data_offset = (cc(d_o, reserved)).to_ulong();
	std::cout << "\t* TCP Data Offset was changed to " << ((hdr->data_offset) >> 4) << std::endl;
}

void setTCPFlags(TCPHeader *hdr, bool ns, std::bitset<8> flgs) {
	if (ns) {
		std::bitset<8> tmp(hdr->data_offset);
		tmp.set(0);
		hdr->data_offset = tmp.to_ulong();
	}
	hdr->flags = (char)(flgs.to_ulong());
	std::cout << "\t* Flags were changed to " << (std::bitset<8>(hdr->data_offset))[7] << std::bitset<8>(hdr->flags) << std::endl;
}

void setTCPWindowSize(TCPHeader *hdr, unsigned short val) {
	hdr->window_size = htons(val);
	std::cout << "\t* TCP WindowSize was changed to " << ntohs(hdr->window_size) << std::endl;
}

void setTCPCheckSum(TCPHeader *hdr, unsigned short val) {
	hdr->checksum = htons(val);
	std::cout << "\t* TCP Checksum was changed to " << ntohs(hdr->checksum) << std::endl;
}

void setTCPUrgentPtr(TCPHeader *hdr, unsigned short val) {
	hdr->urgent_pointer = htons(val);
	std::cout << "\t* Urgent Pointer was changed to " << ntohs(hdr->urgent_pointer) << std::endl;
}

//custom packets
UDPHeader* createUDPHeader(unsigned short src, unsigned short dest, unsigned short len, unsigned short sum) {
	UDPHeader *udp = new UDPHeader;
	setSrcPort(udp, src);
	setDestPort(udp, dest);
	setUDPLen(udp, len);
	setUDPSum(udp, sum);
	return udp;
}

TCPHeader* createTCPHeader(unsigned short src, unsigned short dest, unsigned int seq, unsigned int ack, unsigned short d_o, bool ns, std::bitset<8>flgs, unsigned short w_size, unsigned short c_sum, unsigned short u_ptr) {
	TCPHeader *tcp = new TCPHeader;
	std::cout << "New TCPHeader was created!" << std::endl;
	setSrcPort(tcp, src);
	setDestPort(tcp, dest);
	setSeqNum(tcp, seq);
	setAckNum(tcp, ack);
	setTCPDataOffset(tcp, d_o);
	setTCPFlags(tcp, ns, flgs);
	setTCPWindowSize(tcp, w_size);
	setTCPCheckSum(tcp, c_sum);
	setTCPUrgentPtr(tcp, u_ptr);
	return tcp;
}

//Creates Pseudo IP header based on real IP packet
PseudoIPHeader* createPseudoIPHeader(IPHeader* iph) {
	PseudoIPHeader *ps_iph = new PseudoIPHeader;
	ps_iph->src = iph->src;
	ps_iph->dest = iph->dest;
	ps_iph->fixedbits = 0;
	ps_iph->protocol = iph->protocol;
	ps_iph->TCPlen = htons(ntohs(iph->length) - MINIPHEADERLENGTH - ((iph->flgs_offset) & 0x1F));
	return ps_iph;
}

//prints Pseudo IP Header as "field=value" string
void printPseudoIPHeader(PseudoIPHeader* ps_iph) {
	std::cout << "This is Pseudo IP Header:" << std::endl;
	struct in_addr addr;

	addr.s_addr = ps_iph->src;
	char* dot_ip = inet_ntoa(addr);
	std::cout << "Source Address=" << dot_ip << " ";

	addr.s_addr = ps_iph->dest;
	dot_ip = inet_ntoa(addr);
	std::cout << "Destination Address=" << dot_ip << " ";

	std::cout << "Fixed bits=" << (std::bitset<8>(ps_iph->fixedbits)) << " ";
	std::cout << "Protocol=" << getProtocol(ps_iph->protocol) << " ";
	std::cout << "TCP Segment length=" << ntohs(ps_iph->TCPlen);
}

unsigned short b[MAXPACKETSIZE]; //buffer

//Calculates TCP checksum in accordance with specification
//This algorithm is a little bit more sophisticated than ones used for IP and ICMP
unsigned short calcTCPchecksum(IPHeader* iph) { //requires IP header, too
	memset(b, 0, sizeof(b));
	PseudoIPHeader* ps_iph = createPseudoIPHeader(iph); //forms Pseudo IP header 

	TCPHeader *tcp = extractTCPHeader(iph); //prepare TCP packet
	tcp->checksum = 0; //set previous checksum to zero

	unsigned short* first = (unsigned short*)ps_iph; 
	unsigned short* second = (unsigned short*)tcp;

	for (int i = 0; i < 12 / 2; i++) { //copies Pseudo IP header's bytes to the buffer
		b[i] = first[i];
	}
	for (int i = 0; i < (12 + ntohs(ps_iph->TCPlen)) / 2; i++) { //copies TCP header's bytes as well as it's payload
		b[i + 12 / 2] = second[i];
	}

	return (xsum(b, 12 + ntohs(ps_iph->TCPlen))); //now all the data is forwarded to default checksum algorithm
}

//print Transport Layer headers as raw bytes
void printRawTCPHeader(TCPHeader* hdr) {
	CHAR* tmp = (CHAR*)hdr;
	std::cout << "TCP Hexdump: " << std::endl;
	for (int i = 0; i < ((hdr->data_offset) >> 4)*sizeof(DWORD)/sizeof(BYTE); i++) std::cout << std::hex << (unsigned short)((unsigned char)tmp[i]) << " ";
	std::cout << std::dec << std::endl;
}

void printRawUDPHeader(UDPHeader* hdr) {
	CHAR* tmp = (CHAR*)hdr;
	std::cout << "UDP Hexdump: " << std::endl;
	for (int i = 0; i < MINUDPHEADERSIZE; i++) std::cout << std::hex << (unsigned short)((unsigned char)tmp[i]) << " ";
	std::cout << std::dec << std::endl;
}

void printRawPseudoIPHeader(PseudoIPHeader* hdr){
	CHAR* tmp = (CHAR*)hdr;
	std::cout << "Pseudo IP Header Hexdump: " << std::endl;
	for (int i = 0; i < PSEUDOIPHEADERSIZE; i++) std::cout << std::hex << (unsigned short)((unsigned char)tmp[i]) << " ";
	std::cout << std::dec << std::endl;
}
