/*This source file contains realisation for all functions
previously defined in IPHeader.h*/

#define _WINSOCK_DEPRECATED_NO_WARNINGS //gethostbyname() needs it
#define SIO_RCVALL 0x98000001 //Promiscuous Mode constant
#include <iostream>
#include <WinSock2.h>
#include <iomanip>

#include "Init.h"
#include "TCPHeader.h"
#include "IPHeader.h"

WSADATA	wsadata;
SOCKET	s;
char hostname[128];
HOSTENT* phe;
SOCKADDR_IN	sa;
CHAR payload[MAXPACKETSIZE];

//Sets the envirovement for all other processes
void init() { 
	//WSAData stucture contains data related to socket interface version
	//It should be initialized before anything else is done
	auto check = WSAStartup(MAKEWORD(2, 2), &wsadata); 
	if (check != NO_ERROR) std::cout << "Something went wrong: WSAStartup failed" << std::endl;

	s = socket(AF_INET, SOCK_RAW, IPPROTO_IP); //it uses IPv4 addresation, is "raw" and works with Internet Layer packets
	if (s == INVALID_SOCKET) {
		std::cout << "Something went wrong: Invalid Socket (Error Code: " << WSAGetLastError() << ")" << std::endl;
	}

	check = gethostname(hostname, sizeof hostname); //get own name
	HOSTENT* phe = gethostbyname(hostname); //now we can get more data about the host

	ZeroMemory(&sa, sizeof sa);
	sa.sin_family = AF_INET; //it's IPv4
	sa.sin_addr.s_addr = ((struct in_addr*)phe->h_addr_list[0])->s_addr; //host address

	auto status = bind(s, (SOCKADDR*)&sa, sizeof SOCKADDR); //bind socket to own address
	if (status == SOCKET_ERROR) {
		std::cout << "Something went wrong: Unable to connect (Error Code: " << WSAGetLastError() << ")" << std::endl;
	}

	whoIAm(phe); //check current host IP
	setPromiscuousMode();
	std::cout << std::endl;
}

void whoIAm(HOSTENT * phe) { //prints current host IP address
	struct in_addr addr;
	memcpy(&addr, phe->h_addr_list[0], sizeof(struct in_addr));
	std::cout << "Host Address: " << inet_ntoa(addr) << std::endl;
}

//enables Promiscuous mode (i.e., allows to recieve all the packets from local network)
void setPromiscuousMode() {
	DWORD flag = TRUE;
	int ret = ioctlsocket(s, SIO_RCVALL, &flag); //scecific system call
	std::cout << "Promiscuous Mode ON" << std::endl;
}

// captures the packet
IPHeader* sniff() { 
	CHAR btBuffer[MAXPACKETSIZE]; //buffer
	int realSize = recv(s, btBuffer, sizeof(btBuffer), 0); //remove old data
	if (realSize >= sizeof(IPHeader)) { //if any data is recieved...
		std::cout << realSize << "bytes recieved" << std::endl;
		IPHeader* hdr = (IPHeader*)btBuffer; //turns raw bytes into well-formed IP packet
		return hdr;
	}
	return 0;
}

// scans the network until specified number of packets is captured 
void scan(int lim) {
	for (int i = 0; i < lim; i++) {
		IPHeader* iph = sniff(); //current packet
		printIPheader(iph); //IP headers always present, so print it

		// check if payload contains any familiar protocol...
		// if it does, process it, too
		if (iph->protocol == IPPROTO_TCP) { 
			std::cout << std::setw(4) << "\tThat's TCP:" << std::endl;
			TCPHeader* ret = extractTCPHeader(iph);
			printTCPHeader(ret);
		}
		else if (iph->protocol == IPPROTO_UDP) {
			std::cout << std::setw(4) << "\tThat's UDP:" << std::endl;
			UDPHeader* ret = extractUDPHeader(iph);
			printUDPHeader(ret);
		}
		else if (iph->protocol == IPPROTO_ICMP) {
			std::cout << std::setw(4) << "\tThat's ICMP:" << std::endl;
			ICMPHeader* ret = extractICMPHeader(iph);
			printICMPHeader(ret);
		}
		std::cout << std::endl;
	}
}

//functions below allows to add IP header to the existing TCP, UDP or ICMP header
CHAR fullPacket[MAXPACKETSIZE]; //buffer
IPHeader* wrap(IPHeader* iph, UDPHeader* udp) {
	memset(fullPacket, 0, sizeof(fullPacket));

	CHAR* c_iph = (CHAR*)iph;
	CHAR* c_udp = (CHAR*)udp;

	for (int i = 0; i < 20; i++) fullPacket[i] = c_iph[i];
	for (int i = 0; i < 8; i++) fullPacket[i + 20] = c_udp[i];

	return (IPHeader*)fullPacket;
}

IPHeader* wrap(IPHeader* iph, TCPHeader* tcp) {
	memset(fullPacket, 0, sizeof(fullPacket));

	CHAR* c_iph = (CHAR*)iph;
	CHAR* c_tcp = (CHAR*)tcp;

	for (int i = 0; i < 20; i++) fullPacket[i] = c_iph[i];
	for (int i = 0; i < 20; i++) fullPacket[i + 20] = c_tcp[i];

	
	return (IPHeader*)fullPacket;
}

IPHeader* wrap(IPHeader* iph, ICMPHeader* icmp) {
	memset(fullPacket, 0, sizeof(fullPacket));

	CHAR* c_iph = (CHAR*)iph;
	CHAR* c_icmp = (CHAR*)icmp;

	for (int i = 0; i < MINIPHEADERLENGTH; i++) fullPacket[i] = c_iph[i];
	for (int i = 0; i < 12; i++)fullPacket[i + MINIPHEADERLENGTH] = c_icmp[i];

	return (IPHeader*)fullPacket;
}

//Calculates the checksum in accordance to RFC-1122 upon random raw bytes array
unsigned short xsum (unsigned short *data, int len) {
	int result = 0;
	for (int i = 0; i < len / 2; i++) {
		result += *data;
		data++;
	}
	while (result >> 16)result = (result & 0xffff) + (result >> 16);
	return ~result;
}