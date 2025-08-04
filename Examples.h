/*
This header file contains some examples
demonstrating program's key features.
You can run it by calling equivalent function
from main(). For instanse, if you want to
execute first one, just call testOne() 
inside main()'s body.
*/

#pragma once
#define WIN32_LEAN_AND_MEAN 
#define _WINSOCK_DEPRECATED_NO_WARNINGS //is nessessary for gethostbyname() usage
#define _CRT_SECURE_NO_WARNINGS 
#include <iostream>
#include <iomanip>
#include <WinSock2.h>
#include <bitset>
#include <cstring>
#include <Ws2tcpip.h>
#include <ctime>

#pragma comment(lib, "Ws2_32.lib")

#include "Init.h"
#include "IPHeader.h"
#include "TCPHeader.h"

//Test 1 - just listening
void testOne() {
	init(); // initializes WSAData, raw socket and other essencial componts
	scan(1000); //captures & print specified number of packets
}

//Test 2 - data + hexdump
void testTwo() {
	init();
	for (int i = 0; i < 10; i++) { //just the same thing, but with hex values of the headers
		IPHeader* iph = sniff(); //capturing some raw IP packet
		printIPheader(iph); //Prints IP header (but not the body!)
		printRawIPHeader(iph); //Prints IP header hexdump

		//if IP packet contains TCP, UDP or ICMP payload, program extrates it too
		if (iph->protocol == IPPROTO_TCP) { 
			std::cout << std::setw(4) << "\tThat's TCP:" << std::endl;
			TCPHeader* ret = extractTCPHeader(iph); //Extract the payload
			printTCPHeader(ret); 
			//as soon as Transport Layer header is recogniged, 
			//it can be printed in well-structured, readable form
			printRawTCPHeader(ret); //hexdump
		}
		else if (iph->protocol == IPPROTO_UDP) { //same for UDP 
			std::cout << std::setw(4) << "\tThat's UDP:" << std::endl;
			UDPHeader* ret = extractUDPHeader(iph);
			printUDPHeader(ret);
			printRawUDPHeader(ret);
		}
		else if (iph->protocol == IPPROTO_ICMP) { //and ICMP
			std::cout << std::setw(4) << "\tThat's ICMP:" << std::endl;
			ICMPHeader* ret = extractICMPHeader(iph);
			printICMPHeader(ret);
			printRawICMPHeader(ret);
		}
		std::cout << std::endl;

		std::cout << std::endl;
	}
}

//Test 3 - Editing captured packet
void testThree() {
	char google[] = "8.8.8.8"; //random IP address

	init();
	IPHeader* iph = sniff(); //capture some IP packet
	printIPheader(iph); //print the original packet
	//printRawIPHeader(iph);
	setSourceAddress(iph, google); //now let's change value of the Source Address field to given one
	setID(iph, 10); // and set ID to 10
	printIPheader(iph); // print modificated packet
	//printRawIPHeader(iph);
	std::cout << std::endl;
}

//Test 4 - create & send raw IP packet (header only)
void testFour() {
	init();
	char s[] = "192.168.1.38"; //source address - equals to real host's IP
	char d[] = "192.168.1.1"; //random destination address

	//create new IPHeader with custom field values
	IPHeader* myOwnIPHeader = createIPHeader(4, 5, 0, 50, 16, 0, 0, 10, IPPROTO_IP, 123, s, d); 

	printIPheader(myOwnIPHeader); //check if everything is corrrect
	printRawIPHeader(myOwnIPHeader);

	sendIPPacket(myOwnIPHeader, d); //try to send formed IP packet

	scan(); //scan the network for sent packet
	// it should be here!
}

//Test 5 - create & send raw IP packet(header only)
void testFive() {
	init();
	char s[] = "1.1.1.1"; //now source address is different from host's one
	char d[] = "192.168.1.1"; //random destination address

	//create new IPHeader with custom field values
	IPHeader* myOwnIPHeader = createIPHeader(4, 5, 0, 40, 17, 0, 0, 12, IPPROTO_IP, 123, s, d);

	printIPheader(myOwnIPHeader); //check if everything is corrrect
	printRawIPHeader(myOwnIPHeader);

	sendIPPacket(myOwnIPHeader, d); //try to send formed IP packet

	scan();//scan the network for sent packet
	//scanning works well, but sent packet is missing...
}

//Test 6 - create & send own UDP datagram
void testSix() { 
	init();
	char s[] = "192.168.1.38"; //source address - equals to real host's IP
	char d[] = "192.168.1.1"; //random destination address

	//create IP and UDP headers with custom field values
	IPHeader* myOwnIPHeader = createIPHeader(4, 5, 0, MINIPHEADERLENGTH + MINUDPHEADERSIZE, 16, 0, 0, 10, IPPROTO_UDP, 123, s, d);
	UDPHeader* udp = createUDPHeader(1, 1, 8, 0);

	//wrap() functions turns UDP header into IP header's payload
	myOwnIPHeader = wrap(myOwnIPHeader, udp);

	sendIPPacket(myOwnIPHeader, d); //try to send formed IP packet
	scan(); //scan the network for sent packet
	// should work well!
}

// Test 7 - Calculating IP & TCP checksums
void testSeven() {
	init();
	IPHeader* iph = sniff(); //capture some IP packet
	printIPheader(iph); // now we can see it's original checksum...

	//... and compare it with own results:
	std::cout << "\nRecalculated IP xsum: " << ntohs(calcIPxsum(iph)) << std::endl;
	//TCP uses checksums too:
	if (iph->protocol == IPPROTO_TCP) {
		std::cout << "\nThat's TCP" << std::endl;
		printTCPHeader(extractTCPHeader(iph));

		std::cout << "\nChecksum recalculated: " << ntohs(calcTCPchecksum(iph)) << std::endl;
	}
}

// Test 8 - create & send own TCP segment
void testEight() { 
	char s[] = "192.168.1.38"; //source address - equals to real host's IP
	char d[] = "192.168.1.1"; //random destination address
	init();

	//create new IP header with custom user values
	IPHeader *iph = createIPHeader(4, 5, 0, 40, 16, 0, 0, 10, IPPROTO_TCP, 0, s, d);
	iph->xsum = calcIPxsum(iph); //set correct checksum for IP Header

	//create new TCP header with custom user values
	TCPHeader *tcp = createTCPHeader(1234, 50000, 0,0,0,1, 0x02 ,40,0,0);
	// SYN flag is set, so it will emulate connection request

	tcp->checksum = calcTCPchecksum(wrap(iph, tcp)); //set correct checksum for TCP Header

	iph = wrap(iph, tcp); //now we can combine both structures into one packet

	std::cout << "Data to send:" << std::endl; //print formed data
	printIPheader(iph);
	printTCPHeader(extractTCPHeader(iph));
	std::cout << "\n***\n" << std::endl;
	sendIPPacket(iph, d); //try to send packet

	scan(); //Packet is missing, because one's not allowed to use TCP with raw sockets!
}

//Test 9 - Sending Ping request
void testNine() {
	init();
	
	char s[] = "192.168.1.38"; //source address - equals to real host's IP
	char d[] = "8.8.8.8"; //random destination address

	sendPingRequest(s, d); //this function forms default ping request message,
	//forward it to destinaton address, and recieves reply

	scan(10); //now scanning can be resumed
	WSACleanup();
}

// Test 10 - Time performance metrics
// allows to define average & longest time to
// capture & process a packet
void testTen() { 
	init();

	int numberOfTests=100; //should be big enougth for statistics
	int sum = 0; // used for average time 
	int max = 0; // longest time

	for (int i = 0; i < numberOfTests; i++) {
		unsigned int start_time = clock(); //start time
		IPHeader* iph = sniff(); //capture the packet
		printIPheader(iph); //print the packet
		// now we need to extract & print transport layer headers, too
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
		else if (iph->protocol == IPPROTO_ICMP) { //Not a Transport Layer header, but also works upon IP
			std::cout << std::setw(4) << "\tThat's ICMP:" << std::endl;
			ICMPHeader* ret = extractICMPHeader(iph);
			printICMPHeader(ret);
		}
		std::cout << std::endl;
		unsigned int end_time = clock(); //work done, so record the time...
		sum += end_time - start_time; //we'll need it later
		if (end_time - start_time > max) max = end_time - start_time; //update longest time if needed
		std::cout << end_time - start_time << "ms requered for this packet."<< std::endl; // console output
	}
	//Print the results
	std::cout << "Average time: " <<sum/numberOfTests<< " ms"<< std::endl;
	std::cout << "Longest time: " << max << " ms" << std::endl;
}
