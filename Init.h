/*
This header file contains definitions for essencial
programs function as well as some common objects 
(constants, WSAdata, sockets, etc...)
*/

#pragma once
#include <iostream>
#include <WinSock2.h>
#include "IPHeader.h"
#include "TCPHeader.h"
#pragma comment(lib, "Ws2_32.lib") //is used for WSAData
#define MAXPACKETSIZE  65535

//Setting the enviroment...
void whoIAm(HOSTENT * phe); 
void setPromiscuousMode();
void init();

//Scanning the network...
IPHeader* sniff();
void scan(int lim=10);

//Preparing the packets...
IPHeader* wrap(IPHeader* iph, UDPHeader* udp);
IPHeader* wrap(IPHeader* iph, TCPHeader* tcp);
IPHeader* wrap(IPHeader* iph, ICMPHeader* icmp);

//Common utils
unsigned short xsum(unsigned short *data, int len);
