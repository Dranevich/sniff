/*
This header file contains definitions for IPHeader and
ICMPHeader structures as well as declares functions
related to IP protocol and/or Internet Layer features
*/

#pragma once
#include <string>
#include <WinSock2.h>
#define MAXPACKETSIZE  65535 //максимальный размер IP-пакета вместе с полезной нагрузкой в байтах
#define MINIPHEADERLENGTH 20
#define MINICMPHEADERLENGTH 12

struct IPHeader //IPHeader in accordance with RFC-791
{
	unsigned char  ver_len;
	unsigned char  tos;
	unsigned short length;	
	unsigned short id;
	unsigned short flgs_offset;	
	unsigned char  ttl;	
	unsigned char  protocol;
	unsigned short xsum;
	unsigned long  src;
	unsigned long  dest;
	unsigned short* params;
	unsigned char* data;
};

struct ICMPHeader { //ICMPHeader in accordance with RFC-792
	unsigned char type;
	unsigned char code;
	unsigned short checksum;
	unsigned short id;
	unsigned short seq;
	unsigned char payload[32];
};

//Print the IP Header
std::string getProtocol(unsigned char c);
void printIPheader(IPHeader* iph);
void printRawIPHeader(IPHeader* iph);
void printRawICMPHeader(ICMPHeader* icmp);

//Extract & Print ICMP Headers
ICMPHeader* extractICMPHeader(IPHeader* iph);
void printICMPHeader(ICMPHeader* iph);

//setter functions for IP Header
void setVerLen(IPHeader*& iph, int vers, int ihdl);
void setTos(IPHeader*& iph, unsigned char val);
void setLength(IPHeader*& iph, unsigned short val);
void setID(IPHeader*& iph, unsigned short val);
void setFlgsOffset(IPHeader*& iph, int flags, int offset);
void setTtl(IPHeader*& iph, unsigned char val);
void setProtocol(IPHeader*& iph, unsigned char val);
void setXsum(IPHeader*& iph, unsigned short val);
void setSourceAddress(IPHeader*& iph, char val[]);
void setDestinationAddress(IPHeader*& iph, char val[]);

//allows to create custom IPHeader 
IPHeader* createIPHeader(int vers, int ihdl, unsigned char tos, unsigned short len,
	unsigned short id, int flags, int offset, unsigned char ttl, unsigned char protocol,
	unsigned short xsum, char src[], char dest[]);

ICMPHeader* pingRequest(); //returns default ping request message

void sendIPPacket(IPHeader* iph, char dest[]); //Sends IP-wrapped packet to specified address via raw socket
void sendPingRequest(char src[], char dest[]); //Sends default ping request to specified address raw socket
IPHeader* recievePingReply(SOCKET &rawSocket); // Function used to recieve ping reply after request had been sent

//Checksums for specified protocol
unsigned short calcIPxsum(IPHeader* iph); 
unsigned short calcICMPxsum(ICMPHeader* iph, int);

