/*
This header file contains definitions for Transport layer 
headers as well as declares other functions related to Transport Layer
*/

#pragma once
#include <iostream>
#include <iomanip>
#include <bitset>
#include "IPHeader.h"
#define MINTCPHEADERSIZE 20
#define MINUDPHEADERSIZE 8
#define PSEUDOIPHEADERSIZE 12
#define MAXTCPHEADERSIZE 65535

struct TCPHeader //TCP header in accordance with RFC-793
{
	unsigned short src;
	unsigned short dest;
	unsigned int seq_num;
	unsigned int ack_num;
	unsigned char data_offset;
	unsigned char flags;
	unsigned short window_size;
	unsigned short checksum;
	unsigned short urgent_pointer;
	unsigned char* options;
	unsigned char* data;
};

struct UDPHeader //UDP header in accordance with RFC-768
{
	unsigned short   src;
	unsigned short   dest;
	unsigned short   udp_len;
	unsigned short   udp_sum; //is not used in IPv4
	unsigned char* data;
};

struct PseudoIPHeader //not a real header, but we need it for checksum calculation
{
	unsigned long  src;
	unsigned long  dest;
	unsigned char fixedbits;
	unsigned char protocol;
	unsigned short TCPlen;
};

//extract trasport layer headers from IP header 
TCPHeader* extractTCPHeader(IPHeader* iph);
UDPHeader* extractUDPHeader(IPHeader* iph);

//print each header
void printTCPHeader(TCPHeader* tcp);
void printUDPHeader(UDPHeader* tcp);
void printPseudoIPHeader(PseudoIPHeader* ps_iph);

void printRawTCPHeader(TCPHeader* tcp);
void printRawUDPHeader(UDPHeader* tcp);
void printRawPseudoIPHeader(PseudoIPHeader* ps_iph);

//TCP setters
void setSrcPort(TCPHeader *hdr, unsigned short val);
void setDestPort(TCPHeader *hdr, unsigned short val);
void setSeqNum(TCPHeader *hdr, unsigned int val);
void setAckNum(TCPHeader *hdr, unsigned int val);
void setTCPDataOffset(TCPHeader *hdr, unsigned short data);
void setTCPFlags(TCPHeader *hdr, bool ns, std::bitset<8> flgs);
void setTCPWindowSize(TCPHeader *hdr, unsigned short val);
void setTCPCheckSum(TCPHeader *hdr, unsigned short val);
void setTCPUrgentPtr(TCPHeader *hdr, unsigned short val);

//UDP setters
void setSrcPort(UDPHeader *hdr, unsigned short val);
void setDestPort(UDPHeader *hdr, unsigned short val);
void setUDPLen(UDPHeader *hdr, unsigned short val);
void setUDPSum(UDPHeader *hdr, unsigned short val);

//customized packets
TCPHeader* createTCPHeader(unsigned short src, unsigned short dest, unsigned int seq, unsigned int ack, unsigned short d_o, bool ns, std::bitset<8>flgs, unsigned short w_size, unsigned short c_sum, unsigned short u_ptr);
UDPHeader* createUDPHeader(unsigned short src, unsigned short dest, unsigned short len, unsigned short sum);
PseudoIPHeader* createPseudoIPHeader(IPHeader* iph);

//Calculates TCP checksum
unsigned short calcTCPchecksum(IPHeader* iph);
