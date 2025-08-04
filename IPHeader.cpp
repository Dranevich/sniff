/*This source file contains realisations for all functions
previously defined in IPHeader.h*/

#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include "Init.h"
#include "IPHeader.h"
#include "TCPHeader.h"
#include <iostream>
#include <bitset>
#include <WinSock2.h>
#include <iomanip>
#include <string>
#include <Ws2tcpip.h>

#pragma comment(lib, "Ws2_32.lib")
int sequence = 0;

//prints IP Header as "field=value" string
void printIPheader(IPHeader* iph) {
	std::cout << "ver=" << ((iph->ver_len) >> 4) << " "; //version and length values are stored inside one char field
	std::cout << "h_len=" << ((iph->ver_len) & 0xF) << " "; //so we need to use some bitwise operations
	std::cout << "tos=" << (std::bitset<8>(iph->tos)) << " ";
	std::cout << "len=" << ntohs(iph->length) << " "; //ntohs() converts data from network to host byte order
	std::cout << "id=" << ntohs(iph->id) << " ";
	std::cout << "flags=" << (std::bitset<8>(iph->flgs_offset) >> 5).to_ulong() << " "; //"flags" is a set of separate bits 
	std::cout << "offset=" << ((iph->flgs_offset) & 0x1F) << " ";
	std::cout << "ttl=" << (std::bitset<8>(iph->ttl)).to_ulong() << " ";
	std::cout << "protocol=" << getProtocol(iph->protocol) << " "; 
	std::cout << "xsum=" << ntohs(iph->xsum) << " ";

	//IP adresses requires some extra convertations... 
	struct in_addr addr;
	addr.s_addr = iph->src;
	//inet_ntoa() allows to convert raw IP values into it standart dotted form...
	//... but it can be implemented with in_addr stuctures only!
	char* dot_ip = inet_ntoa(addr); 
	std::cout << "Source Address: " << dot_ip << " ";

	addr.s_addr = iph->dest; //same for destination IP
	dot_ip = inet_ntoa(addr);
	std::cout << "Destination Address: " << dot_ip;
	std::cout << "\n";
}

// converts protocol code into it's name
// if input value is invalid or unknown, returns "-" 
std::string getProtocol(unsigned char c) {
	std::string s = "-";
	switch (c) {
	case IPPROTO_IP:
		s = "IP";
		break;
	case IPPROTO_ICMP:
		s = "ICMP";
		break;
	case IPPROTO_IGMP:
		s = "IGMP";
		break;
	case IPPROTO_GGP:
		s = "GGP";
		break;
	case IPPROTO_TCP:
		s = "TCP";
		break;
	case IPPROTO_PUP:
		s = "PUP";
		break;
	case IPPROTO_UDP:
		s = "UDP";
		break;
	case IPPROTO_IDP:
		s = "IDP";
		break;
	case IPPROTO_IPV6:
		s = "IPv6";
		break;
	case IPPROTO_ND:
		s = "ND";
		break;
	case IPPROTO_ICLFXBM:
		s = "IPPROTO_ICLFXBM";
		break;
	case IPPROTO_ICMPV6:
		s = "ICMPv6";
		break;
	}
	return s;
}

// set of functions used to extract IP header payload into separate data structures
// in accordance with their protocol type
CHAR bf[MAXPACKETSIZE]; //common buffer

//not a Transport layer header, but also works upon IP 
ICMPHeader* extractICMPHeader(IPHeader* iph) {
	CHAR* tmp = (CHAR*)iph; //original packet as a raw bytes array
	memset(bf, 0, sizeof(bf)); //cleaning the buffer

	for (int i = 0; i < ntohs(iph->length) - 20; i++) { //copies payload, but not an IP header
		bf[i] = (unsigned char)tmp[i + 20];
	}
	ICMPHeader *icmp = (ICMPHeader*)((unsigned char*)(bf)); //structurizes the data
	return icmp;
}

//prints ICMP headers in "field=value" format
void printICMPHeader(ICMPHeader *icmp) {
	std::cout << "type=" << (std::bitset<8>(icmp->type)).to_ulong() << " ";
	std::cout << "code=" << (std::bitset<8>(icmp->code)).to_ulong() << " ";
	std::cout << "xsum=" << ntohs(icmp->checksum) << " ";
	std::cout << "id=" << ntohs(icmp->id) << " ";
	std::cout << "seq_number=" << ntohs(icmp->seq) << " ";
	std::cout << std::endl;
}

//prints IP header hexdump
void printRawIPHeader(IPHeader* iph) {
	CHAR* tmp = (CHAR*)iph;
	std::cout << "Hexdump: " << std::endl;
	for (int i = 0; i < MINIPHEADERLENGTH + ((iph->flgs_offset) & 0x1F); i++) std::cout << std::hex << (unsigned short)((unsigned char)tmp[i]) << " ";
	std::cout << std::dec << std::endl;
}

//prints ICMP header hexdump
void printRawICMPHeader(ICMPHeader* icmp) {
	CHAR* tmp = (CHAR*)icmp;
	std::cout << "Hexdump: " << std::endl;
	for (int i = 0; i < 12; i++) std::cout << std::hex << (unsigned short)((unsigned char)tmp[i]) << " ";
	std::cout << std::dec << std::endl;
}

//SETTER FUNCTIONS
template <size_t N1, size_t N2 > std::bitset <N1 + N2> concat(const std::bitset <N1>& b1, const std::bitset <N2>& b2) {
	std::string s1 = (b1.to_string());
	std::string s2 = (b2.to_string());
	return std::bitset <N1 + N2>(s1 + s2);
}

void setVerLen(IPHeader*& iph, int vers, int ihdl) {
	std::bitset<4> b_v(vers);
	std::bitset<4> b_i(ihdl);
	iph->ver_len = (concat(b_v, b_i)).to_ulong();
	std::cout << "\t* Version/Length was changed to: " << concat(b_v, b_i) << std::endl;
}

void setTos(IPHeader*& iph, unsigned char val) {
	iph->tos = val;
	std::cout << "\t* ToS was changed to: " << std::bitset<8>(val) << std::endl;
}

void setLength(IPHeader*& iph, unsigned short val) {
	iph->length = htons(val);
	std::cout << "\t* Length was changed to: " << val << std::endl;
}

void setID(IPHeader*& iph, unsigned short val) {
	iph->id = htons(val);
	std::cout << "\t* ID was changed to: " << val << std::endl;
}

void setFlgsOffset(IPHeader*& iph, int flags, int offset) {
	std::bitset<3> b_f(flags);
	std::bitset<5> b_o(offset);
	iph->flgs_offset = (concat(b_f, b_o)).to_ulong();
	std::cout << "\t* Flags/Offset were changed to: " << concat(b_f, b_o) << std::endl;
}

void setTtl(IPHeader*& iph, unsigned char val) {
	iph->ttl = val;
	std::cout << "\t* TTL was changed to: " << (std::bitset<8>(iph->ttl)).to_ulong() << std::endl;
}

void setProtocol(IPHeader*& iph, unsigned char val) {
	iph->protocol = val;
	std::cout << "\t* Protocol was changed to: " << getProtocol(iph->protocol) << std::endl;
}

void setXsum(IPHeader*& iph, unsigned short val) {
	iph->xsum = htons(val);
	std::cout << "\t* Xsum was changed to: " << val << std::endl;
}

void setSourceAddress(IPHeader*& iph, char val[]) {
	sockaddr_in saServer;
	saServer.sin_addr.s_addr = inet_addr(val);
	iph->src = saServer.sin_addr.s_addr;
	std::cout << "\t* Source Address was changed to: " << val << std::endl;
}

void setDestinationAddress(IPHeader*& iph, char val[]) {
	sockaddr_in saServer;
	saServer.sin_addr.s_addr = inet_addr(val);
	iph->dest = saServer.sin_addr.s_addr;
	std::cout << "\t* Destination Address was changed to: " << val << std::endl;
}

// CREATE CUSTOM IPHEADER
// all fields' values are set separatly, so they can be customized at one's choise
IPHeader* createIPHeader(int vers, int ihdl, unsigned char tos, unsigned short len,
	unsigned short id, int flags, int offset, unsigned char ttl, unsigned char protocol,
	unsigned short xsum, char src[], char dest[]) { 
	IPHeader* hd = new IPHeader; //allocate some memory for a new header
	std::cout << "New IPHeader was created!" << std::endl;
	if (hd) { //now we can fill it vith custom values
		setVerLen(hd, vers, ihdl);
		setTos(hd, tos);
		setLength(hd, len);
		setID(hd, id);
		setFlgsOffset(hd, flags, offset);
		setTtl(hd, ttl);
		setProtocol(hd, protocol);
		setXsum(hd, xsum);
		setSourceAddress(hd, src);
		setDestinationAddress(hd, dest);
	}
	return hd;
}

//sends IP-based packets via RAW socket
void sendIPPacket(IPHeader* iph, char dest[]) {
	SOCKET so; //another socket for sending messages
	int on = 1; //flag

	sockaddr_in sockadr;
	sockadr.sin_family = AF_INET;

	so = socket(AF_INET, SOCK_RAW, IPPROTO_RAW); //it uses IPv4 and supports any kind of upper layer protocol
	setsockopt(so, IPPROTO_IP, IP_HDRINCL, (char*)&on, sizeof(so)); //declare that IP header is already included 

	sockadr.sin_addr.s_addr = inet_addr(dest); //set destination address
	sockadr.sin_port = htons(50000); //destination port

	char tmp[MAXPACKETSIZE]; //buffer
	memcpy(tmp, iph, ntohs(iph->length)); //copies bytes of original packet to the buffer

	//sendto() is a system call that forwards packets for sending to the destination address
	//but it doesn't garant that the packet would be really sent!
	int check = sendto(so, tmp, ntohs(iph->length), 0, (struct sockaddr*)&sockadr, sizeof(sockadr));

	std::cout << check << " bytes sent.\n" << std::endl;
	closesocket(so); //close socket befor leaving the function
	
}

//Calculates IP checksum in accordance with RFC-791
unsigned short calcIPxsum(IPHeader* iph) { // returns network byte order
	iph->xsum = 0; //part of the checksum calculation algorithm
	unsigned short* c_iph = (unsigned short*)iph;
	return (xsum(c_iph, MINIPHEADERLENGTH+((iph->flgs_offset) & 0x1F)));
}

//Calculates ICMP checksum
unsigned short calcICMPxsum(ICMPHeader* icmp, int len) { // return network byte order
	icmp->checksum = 0;
	unsigned short* c_icmp = (unsigned short*)icmp;
	return (xsum(c_icmp, len));
}

//Returns default ICMP ping request message
ICMPHeader* pingRequest() {
	ICMPHeader *icmp = new ICMPHeader(); //allocate memory
	icmp->type = 8; //poins that it's ping request
	icmp->code = 0;
	icmp->seq = htons(sequence++); //sequence number, if needed
	icmp->id = htons(16); //can be set to random value

	icmp->checksum = calcICMPxsum(icmp, sizeof(*icmp) ); //set correct checksum
	memset(icmp->payload, 0, sizeof(icmp->payload));
	return icmp;
}

//allows to send ping requests and recieve reply
void sendPingRequest(char src[], char dest[]) {
	SOCKET rawSocket; //another socket for sending ICMP messages
	LPHOSTENT lpHost;
	int on = 1;
	struct sockaddr_in sDest;
	struct sockaddr_in sSrc;

	rawSocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP); //still raw, but can be used with ICMP only
	if (rawSocket == SOCKET_ERROR)
	{
		std::cout<<"-- Something went wrong: cannot create new socket descriptor"<<std::endl;
		return;
	}
	else std::cout << "-- ICMP socket was succesfully created!" << std::endl;

	lpHost = gethostbyname(dest); //check if destination address is correct
	if (lpHost == NULL)
	{
		std::cout << "-- Something went wrong: target IP address is not found" << std::endl;
		return;
	}
	else std::cout << "-- Target IP address is correct!" << std::endl;

	sDest.sin_addr.s_addr = *((u_long FAR *) (lpHost->h_addr)); //filling sockaddr_in with destination address
	sDest.sin_family = AF_INET;
	sDest.sin_port = 0; // ICMP does not require specific port number

	ICMPHeader* echoReq = pingRequest(); //request message

	int check = sendto(rawSocket, (LPSTR)echoReq, sizeof(ICMPHeader),
		0, (LPSOCKADDR)&sDest, sizeof(SOCKADDR_IN)); //send!
	std::cout << check << " bytes sent!\n\n" << std::endl; 

	//recieves ping reply via same socket
	recievePingReply(rawSocket); 
	
	check=closesocket(rawSocket); //close the socket
}

IPHeader* recievePingReply(SOCKET &rawSocket) {
	CHAR icmpBuf[MAXPACKETSIZE]; //recieving buffer

	//first packet is our own request and the second one is a reply
	for (int i = 0; i < 2; i++) { 
		int realSize = recv(rawSocket, icmpBuf, sizeof(icmpBuf), 0); //reads the data
		if (realSize >= sizeof(IPHeader)) {
			std::cout << realSize << "bytes recieved BY ICMP SOCKET" << std::endl;
			IPHeader* hdr = (IPHeader*)icmpBuf; //ICMP packet is wrapped inside IP header
			printIPheader(hdr);
			if (hdr->protocol == IPPROTO_ICMP) {
				std::cout << std::setw(4) << "\tThat's ICMP:" << std::endl;
				ICMPHeader* ret = extractICMPHeader(hdr); //now extract the reply
				printICMPHeader(ret);
			}
			std::cout << std::endl;
		}
	} 
	return 0;
}

