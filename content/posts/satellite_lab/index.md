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

#### What is a Radio Wave?

To preface, it's important to know what a wave really is. We all see it represented by that classic little squiggle (a wave). It goes up, it goes to the middle, then it goes down. Rinse and repeat.

But...what actually *is* it? This is kind of an abstract depiction, really. What does it actually represent?

I will try not to go in *too much* detail, both for the sake of post length, and because I don't have a PhD in any field relevant to this.

Anyway, let's first look at a sound wave. A sound wave is simple enough, you make a vibration, and the vast amount of air molecules vibrate in response. They, in turn, carry that vibration along some distance, with it gradually decreasing in intensity overtime. It is akin to throwing a rock into the water and watching the ripples, hence, sound *wave*.

But what about light waves (since radio waves are a form of light)?

Well, they essentially function the same to a sound wave, except instead of *air* transmitting a wave, it is an electromagnetic field.

An electromagnetic field is essentially a fundemental property of the universe. At each point in the universe, there exists an arrow. Positively charged particles are pushed in the direction of such arrow, and negative charges are pushed in the opposite direction.

Light waves are just the distrubances in such electromagnetic field, where in the path of the light wave, each point's arrow oscillates. It has a force in one direction, then in the middle it has no force, and it goes in the other direction. Rinse and repeat.

*Frequency* denotes how quickly the oscillation occurs, and *Amplitude* denotes how strong each push is. The further a disturbance spreads out, the less force you get in one specific direction.

High amplitude waves (radio) has more force at each point, so as it spreads out and thins out in a specific direction, it has more energy to give up. This means it can go for longer distances. Low amplitude waves, in contrast, have less force, so the distance is shorter.

So, yeah. That's basically what a radio wave actually is: a disturbance in the electromagnetic field, which can enact force upon particles in its path. Creating encoded disturbances via a transmitter can have this disturbance be used to transmit information.

#### QAM

Satellites use something known as **QAM**. It essentially works by combining Amplitude modulation with Phasing modulation.

First, two waves are sent out, the **I/Q** waves.

Knowing `theta` represents how far along a current wave cycle is (0=start, 180=middle, 360=end), the waves are defined as follows:
1. **I Wave** == `cos(theta)` = `sin(theta + 90deg)`
1. **Q Wave** == `sin(theta)` = `cos(theta - 90deg)`

With `A1` being the amplitude modifier for the **I Wave**, and `A2` being the amplitude modifier for the **Q Wave**, the following wave is sent out:

**Transmitted Wave** == `A1*cos(theta) + A2*sin(theta)`

You can then as the receiver extract the **I Wave** by multiplying this transmitted wave by `cos(theta)` (or `sin(theta)` for the **Q Wave**)

From that, the receiver now knows the amplitude multiplier of either wave, which is used to convey data.

### What data is actually sent?

Now we get to the part that actually matters. We know *how* to send data, but what data do we actually send?

Satellites, usually, use something known as **CCSDS**. 

## Sources to learn more than I covered

1. [NASA](https://www.nasa.gov/smallsat-institute/sst-soa/soa-communications/#9.2.1)
1. [CCSDS](https://ccsds.org/Pubs/133x0b2e2.pdf)

1. [Wikipedia - Electromagnetic Field](https://en.wikipedia.org/wiki/Electromagnetic_field)

1. [CCSDS.py](https://docs.ccsdspy.org/en/latest/user-guide/ccsds.html)