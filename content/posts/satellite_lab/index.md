---
title: 'Satellites: How do we talk to them?'
description: 'I love Kerbal Space Program. I also love cybersecurity/tech. Why not combine both?'
date: '2026-12-14T12:59:25-05:00'
tags: ["space"]
author: "AmeliaYeah"
draft: true
table-of-contents: true
toc-auto-numbering: true
---

Hello to my 2 users of my blog! It's been a while since I made my last post.
1. CTFs went kaput (thanks AI!)
1. I'm ~~currently working on getting~~ employed!
1. All my cool shit for CCDC red team is locked behind the "don't tell anyone because then blue teamers will know" policy.

But, I discovered something really interesting: satellite security. You know, those things that orbit our planet at like 8km/s, or slower if they're higher. Or faster if they're lower. But not too low, because then they become slower thanks to the atmosphere.

Anyway, enough of my yapping. Let's get into the meat and potatoes.

## How does a satellite and groundstation communicate?

For this, let's create an example satellite. The satellite orbits Earth, and it has the following commands:
1. `ping`: The groundstation sends a ping command, and the satellite responds with `pong`
1. `picture`: The groundstation requests the satellite to take a picture of the Earth.

We defined commands, but now we have to figure out how to actually *communicate* with it.

### Radio Waves

First, obviously, we figure out how to actually *transmit* data. For this, we use radio waves. Radio waves are long, so are obviously designed to transmit data to faraway places.

The radio wave itself is a **Carrier Wave**. As in, it is meant to carry information, but is not the actual source of information. The way information is actually transmitted is through **modulation**.

Think of the carrier wave like a slide, and the information as someone sliding down on it. The slide is stable enough for them to use the slide, and go from point A to point B.

#### Modulation

There are three ways to utilize modulation. To convey the differences between them, I will use the analogy of knocking on someone's door. Do note that bit assignments are arbitrary; it does not *have* to be the assignments I put here.
1. Amplitude
	1. This denotes how *powerful* a wave is.
	1. For the analogy:
		1. High amplitude (1 bit): Knocking with a sledgehammer (powerful)
		1. Low amplitude (0 bit): Knocking with your hands (less powerful)
1. Frequency
	1. This denotes how *frequent* a wave is.
	1. For the analogy:
		1. High frequency (1 bit): Knocking on the door quickly
		1. Low frequency (0 bit): Knocking on the door slowly
1. Phasing (with one wave)
	1. This one is a bit less simple.
	1. A wave is segmented into "cycles". For example, look at this example image of a wave (made using my epic design skillz)
		1. ![wave](wave.png)
	1. Phasing, atleast for a single wave, dictates how each cycle looks.
	1. For one bit, the wave cycle is normal. For another, a cycle is flipped.
	1. Let's showcase this in the analogy.
		1. Imagine you knocking in a pattern, where you knock with your knuckles, then you knock with your open palm.
		1. Regular pattern (1 bit): **Knuckles** -> **Palm**
		1. Flipped pattern (0 bit): **Palm** -> **Knuckles**

It's also important to know that these can carry more than just a single bit. I just used "high vs low" to explain the general idea.

#### QAM

Satellites use something known as **QAM**. I won't go into this because I'm probably wrong and it's also a whole other can of worms.

Essentially, two waves are sent out, the **I/Q** waves. These waves are combined into one, and decoded by the receiver.

Knowing `theta` represents how far along a current wave cycle is (0=start, 180=middle, 360=end), the waves are defined as follows:
1. **I Wave** == `cos(theta)` = `sin(theta + 90deg)`
1. **Q Wave** == `sin(theta)` = `cos(theta - 90deg)`

With `A1` being the amplitude modifier for the **I Wave**, and `A2` being the amplitude modifier for the **Q Wave**, the following wave is sent out:

**Transmitted Wave** == `A1*cos(theta) + A2*sin(theta)`

You can then as the receiver, essentially, extract the **I Wave** (and the amplitude multiplier) by multiplying this transmitted wave by `cos(theta)` (or `sin(theta)` for the **Q Wave**)

### TBD

## Sources to learn more than I covered

1. [NASA](https://www.nasa.gov/smallsat-institute/sst-soa/soa-communications/#9.2.1)
1. [CCSDS](https://ccsds.org/Pubs/133x0b2e2.pdf)