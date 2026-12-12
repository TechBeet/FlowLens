# 可达函数逐行角色表（3190 行）

由 `_raw_ui/roles_reachable.py` 生成：每个可达函数一行，含 IAT 签名与直接调用目标。

| addr | name | class | role | evidence |
|---|---|---|---|---|
| 00401000 | `sub_401000` | anonymous:no-strings | pure-helper |  |
| 00401020 | `sub_401020` | anonymous:no-strings | pure-helper |  |
| 00401030 | `sub_401030` | anonymous:other-strings | sync-thread | IAT:InitializeCriticalSection,RegisterWindowMessageA; ->48ded0,48ded0 |
| 004010c0 | `sub_4010C0` | anonymous:no-strings | pure-helper | ->48e270,41db90 |
| 00401140 | `sub_401140` | product | sync-thread | IAT:InitializeCriticalSection,CreateEventA,GetTickCount; ->48e270,41db90 |
| 0040267c | `sub_40267C` | anonymous:no-strings | pure-helper |  |
| 00402688 | `sub_402688` | anonymous:no-strings | pure-helper |  |
| 00402694 | `sub_402694` | anonymous:no-strings | pure-helper |  |
| 004026a0 | `sub_4026A0` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004026b1 | `sub_4026B1` | anonymous:no-strings | pure-helper |  |
| 004026c9 | `??__E?wndNoTopMost@CWnd@@2V1@B@@YAXXZ` | library:mfc | library |  |
| 004026e1 | `??__E_Task_cv_mutex@?A0x9d5c256a@details@Concurrency@@YAXXZ` | library:concurrency | library |  |
| 004026f9 | `??__E?wndTopMost@CWnd@@2V1@B@@YAXXZ` | library:mfc | library |  |
| 00402711 | `sub_402711` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402722 | `sub_402722` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402733 | `sub_402733` | anonymous:no-strings | pure-helper |  |
| 0040273f | `??__E_simpleResourceException@@YAXXZ` | library:cpp-other | library |  |
| 00402779 | `??__E_simpleUserException@@YAXXZ` | library:cpp-other | library |  |
| 004027b3 | `sub_4027B3` | anonymous:no-strings | pure-helper |  |
| 004027bf | `sub_4027BF` | anonymous:no-strings | pure-helper |  |
| 004027cb | `sub_4027CB` | anonymous:no-strings | pure-helper |  |
| 004027d7 | `sub_4027D7` | anonymous:no-strings | pure-helper |  |
| 004027e3 | `sub_4027E3` | anonymous:no-strings | pure-helper |  |
| 004027ef | `sub_4027EF` | anonymous:no-strings | pure-helper |  |
| 004027fb | `sub_4027FB` | anonymous:no-strings | pure-helper |  |
| 00402811 | `sub_402811` | anonymous:no-strings | pure-helper |  |
| 0040281d | `sub_40281D` | anonymous:no-strings | pure-helper |  |
| 00402828 | `sub_402828` | anonymous:no-strings | pure-helper |  |
| 00402833 | `sub_402833` | anonymous:no-strings | pure-helper |  |
| 00402849 | `sub_402849` | anonymous:no-strings | pure-helper |  |
| 00402861 | `sub_402861` | anonymous:no-strings | pure-helper |  |
| 0040286d | `sub_40286D` | anonymous:no-strings | pure-helper |  |
| 00402885 | `sub_402885` | anonymous:no-strings | pure-helper |  |
| 0040289d | `sub_40289D` | anonymous:no-strings | pure-helper |  |
| 004028b3 | `sub_4028B3` | anonymous:no-strings | pure-helper |  |
| 004028cb | `sub_4028CB` | anonymous:no-strings | pure-helper |  |
| 004028e3 | `sub_4028E3` | anonymous:no-strings | pure-helper |  |
| 004028fb | `sub_4028FB` | anonymous:no-strings | pure-helper |  |
| 00402913 | `sub_402913` | anonymous:no-strings | pure-helper |  |
| 0040292b | `sub_40292B` | anonymous:no-strings | pure-helper |  |
| 00402941 | `sub_402941` | anonymous:no-strings | pure-helper |  |
| 0040294d | `sub_40294D` | anonymous:no-strings | pure-helper |  |
| 00402959 | `sub_402959` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 0040296a | `sub_40296A` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 0040297b | `sub_40297B` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 0040298c | `sub_40298C` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 0040299d | `sub_40299D` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004029ae | `sub_4029AE` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004029bf | `sub_4029BF` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004029d0 | `sub_4029D0` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004029e1 | `sub_4029E1` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004029f2 | `sub_4029F2` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402a03 | `sub_402A03` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402a14 | `sub_402A14` | anonymous:no-strings | pure-helper |  |
| 00402a1f | `sub_402A1F` | anonymous:no-strings | pure-helper |  |
| 00402a37 | `sub_402A37` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402a53 | `sub_402A53` | anonymous:no-strings | pure-helper |  |
| 00402a5e | `sub_402A5E` | anonymous:no-strings | pure-helper |  |
| 00402a69 | `sub_402A69` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402a7a | `sub_402A7A` | anonymous:no-strings | pure-helper |  |
| 00402a85 | `sub_402A85` | anonymous:no-strings | pure-helper |  |
| 00402a90 | `sub_402A90` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402aa1 | `sub_402AA1` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402abd | `sub_402ABD` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402ace | `sub_402ACE` | anonymous:no-strings | pure-helper |  |
| 00402ae4 | `sub_402AE4` | anonymous:no-strings | pure-helper |  |
| 00402afa | `sub_402AFA` | anonymous:no-strings | pure-helper |  |
| 00402b06 | `sub_402B06` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402b17 | `sub_402B17` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402b28 | `sub_402B28` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402b39 | `sub_402B39` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402b4a | `sub_402B4A` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402b5b | `sub_402B5B` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402b6c | `sub_402B6C` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402b88 | `sub_402B88` | anonymous:no-strings | pure-helper |  |
| 00402b93 | `sub_402B93` | anonymous:no-strings | pure-helper |  |
| 00402bab | `sub_402BAB` | anonymous:no-strings | pure-helper |  |
| 00402bb6 | `sub_402BB6` | anonymous:no-strings | pure-helper |  |
| 00402bc2 | `sub_402BC2` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402bd3 | `sub_402BD3` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402be4 | `sub_402BE4` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402bf5 | `sub_402BF5` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402c06 | `sub_402C06` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402c17 | `sub_402C17` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402c28 | `sub_402C28` | anonymous:no-strings | pure-helper |  |
| 00402c33 | `sub_402C33` | anonymous:no-strings | pure-helper |  |
| 00402c3f | `sub_402C3F` | anonymous:no-strings | pure-helper |  |
| 00402c49 | `sub_402C49` | anonymous:no-strings | pure-helper |  |
| 00402c5f | `sub_402C5F` | anonymous:no-strings | pure-helper |  |
| 00402c75 | `sub_402C75` | anonymous:no-strings | pure-helper |  |
| 00402c8d | `sub_402C8D` | anonymous:no-strings | pure-helper |  |
| 00402ca5 | `sub_402CA5` | anonymous:no-strings | pure-helper |  |
| 00402cbd | `sub_402CBD` | anonymous:no-strings | pure-helper |  |
| 00402cd5 | `sub_402CD5` | anonymous:no-strings | pure-helper |  |
| 00402ced | `sub_402CED` | anonymous:no-strings | pure-helper |  |
| 00402d05 | `sub_402D05` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402d21 | `sub_402D21` | anonymous:no-strings | pure-helper |  |
| 00402d2d | `sub_402D2D` | anonymous:no-strings | pure-helper |  |
| 00402d39 | `sub_402D39` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402d4a | `sub_402D4A` | anonymous:no-strings | pure-helper |  |
| 00402d55 | `sub_402D55` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402d71 | `sub_402D71` | anonymous:no-strings | pure-helper |  |
| 00402d87 | `sub_402D87` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402d98 | `sub_402D98` | anonymous:no-strings | pure-helper |  |
| 00402da3 | `sub_402DA3` | anonymous:no-strings | pure-helper |  |
| 00402daf | `sub_402DAF` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402dcb | `sub_402DCB` | anonymous:no-strings | pure-helper |  |
| 00402dd6 | `sub_402DD6` | anonymous:no-strings | pure-helper |  |
| 00402de2 | `sub_402DE2` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402df3 | `sub_402DF3` | anonymous:no-strings | pure-helper |  |
| 00402dfe | `sub_402DFE` | anonymous:no-strings | pure-helper |  |
| 00402e09 | `sub_402E09` | anonymous:no-strings | pure-helper |  |
| 00402e1f | `sub_402E1F` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402e30 | `sub_402E30` | anonymous:no-strings | pure-helper |  |
| 00402e3b | `sub_402E3B` | anonymous:no-strings | pure-helper |  |
| 00402e46 | `sub_402E46` | anonymous:no-strings | pure-helper |  |
| 00402e51 | `sub_402E51` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402e6d | `sub_402E6D` | anonymous:no-strings | pure-helper |  |
| 00402e78 | `sub_402E78` | anonymous:no-strings | pure-helper |  |
| 00402e83 | `sub_402E83` | anonymous:no-strings | pure-helper |  |
| 00402e8e | `sub_402E8E` | anonymous:no-strings | pure-helper |  |
| 00402e9a | `sub_402E9A` | anonymous:no-strings | pure-helper |  |
| 00402ea5 | `sub_402EA5` | anonymous:no-strings | pure-helper |  |
| 00402eb1 | `sub_402EB1` | anonymous:no-strings | pure-helper |  |
| 00402ebc | `sub_402EBC` | anonymous:no-strings | pure-helper |  |
| 00402ec7 | `sub_402EC7` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402ed8 | `sub_402ED8` | anonymous:no-strings | pure-helper |  |
| 00402ee3 | `sub_402EE3` | anonymous:no-strings | pure-helper |  |
| 00402efb | `sub_402EFB` | anonymous:no-strings | pure-helper |  |
| 00402f06 | `sub_402F06` | anonymous:no-strings | pure-helper |  |
| 00402f11 | `sub_402F11` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402f2d | `sub_402F2D` | anonymous:no-strings | pure-helper |  |
| 00402f39 | `sub_402F39` | anonymous:no-strings | pure-helper |  |
| 00402f44 | `sub_402F44` | anonymous:no-strings | pure-helper |  |
| 00402f4f | `sub_402F4F` | anonymous:no-strings | pure-helper |  |
| 00402f5b | `sub_402F5B` | anonymous:no-strings | pure-helper |  |
| 00402f67 | `sub_402F67` | anonymous:no-strings | pure-helper |  |
| 00402f72 | `sub_402F72` | anonymous:no-strings | pure-helper |  |
| 00402f7d | `sub_402F7D` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402f99 | `??__E?m_sizeDragSensitivity@CDockablePane@@1VCSize@@A@@YAXXZ` | library:mfc | library | IAT:GetSystemMetrics |
| 00402fb9 | `sub_402FB9` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00402fca | `sub_402FCA` | anonymous:no-strings | pure-helper |  |
| 00402fd5 | `sub_402FD5` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00402ff1 | `sub_402FF1` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403002 | `sub_403002` | anonymous:no-strings | pure-helper |  |
| 0040300d | `sub_40300D` | anonymous:no-strings | pure-helper |  |
| 00403019 | `sub_403019` | anonymous:no-strings | pure-helper |  |
| 00403024 | `sub_403024` | anonymous:no-strings | pure-helper | ->4138c0 |
| 00403040 | `sub_403040` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403051 | `sub_403051` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403062 | `sub_403062` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403073 | `sub_403073` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403084 | `sub_403084` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403095 | `sub_403095` | anonymous:no-strings | pure-helper | ->4138c0 |
| 004030b1 | `sub_4030B1` | anonymous:no-strings | pure-helper | ->4138c0 |
| 004030cd | `sub_4030CD` | anonymous:no-strings | pure-helper |  |
| 004030e5 | `sub_4030E5` | anonymous:no-strings | pure-helper |  |
| 004030f0 | `sub_4030F0` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403101 | `sub_403101` | anonymous:no-strings | pure-helper |  |
| 0040310d | `sub_40310D` | anonymous:no-strings | pure-helper |  |
| 00403118 | `sub_403118` | anonymous:no-strings | pure-helper |  |
| 00403123 | `sub_403123` | anonymous:no-strings | pure-helper | ->4138c0 |
| 0040313f | `sub_40313F` | anonymous:no-strings | pure-helper |  |
| 0040314a | `sub_40314A` | anonymous:no-strings | pure-helper |  |
| 00403156 | `sub_403156` | anonymous:no-strings | pure-helper |  |
| 00403162 | `sub_403162` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403173 | `sub_403173` | anonymous:no-strings | pure-helper |  |
| 0040317e | `sub_40317E` | anonymous:no-strings | pure-helper |  |
| 0040318a | `sub_40318A` | anonymous:no-strings | pure-helper |  |
| 00403195 | `sub_403195` | anonymous:no-strings | pure-helper |  |
| 004031ab | `sub_4031AB` | anonymous:no-strings | pure-helper |  |
| 004031b7 | `sub_4031B7` | anonymous:no-strings | pure-helper |  |
| 004031c2 | `sub_4031C2` | anonymous:no-strings | pure-helper |  |
| 004031cd | `sub_4031CD` | anonymous:no-strings | pure-helper |  |
| 004031d8 | `sub_4031D8` | anonymous:no-strings | pure-helper |  |
| 004031e3 | `sub_4031E3` | anonymous:no-strings | pure-helper |  |
| 004031ee | `sub_4031EE` | anonymous:no-strings | pure-helper | ->4138c0 |
| 0040320a | `sub_40320A` | anonymous:no-strings | pure-helper |  |
| 00403220 | `sub_403220` | anonymous:no-strings | pure-helper |  |
| 00403230 | `sub_403230` | anonymous:no-strings | pure-helper |  |
| 00403240 | `sub_403240` | anonymous:no-strings | pure-helper |  |
| 00403250 | `sub_403250` | anonymous:no-strings | pure-helper |  |
| 00403260 | `sub_403260` | anonymous:no-strings | pure-helper |  |
| 00403270 | `sub_403270` | anonymous:no-strings | pure-helper |  |
| 00403290 | `sub_403290` | anonymous:no-strings | pure-helper |  |
| 004032a0 | `sub_4032A0` | anonymous:no-strings | pure-helper |  |
| 004032b0 | `sub_4032B0` | anonymous:no-strings | pure-helper |  |
| 004032c0 | `sub_4032C0` | anonymous:no-strings | pure-helper |  |
| 004032d0 | `sub_4032D0` | anonymous:no-strings | pure-helper |  |
| 004032e0 | `sub_4032E0` | anonymous:no-strings | pure-helper |  |
| 004032f0 | `sub_4032F0` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403310 | `sub_403310` | anonymous:no-strings | pure-helper | IAT:RegisterClipboardFormatA |
| 00403330 | `sub_403330` | anonymous:no-strings | pure-helper | IAT:RegisterClipboardFormatA |
| 00403350 | `sub_403350` | anonymous:no-strings | pure-helper |  |
| 00403360 | `sub_403360` | anonymous:no-strings | pure-helper |  |
| 00403370 | `sub_403370` | anonymous:no-strings | pure-helper |  |
| 00403380 | `sub_403380` | anonymous:no-strings | pure-helper |  |
| 00403390 | `sub_403390` | anonymous:no-strings | pure-helper |  |
| 004033a0 | `sub_4033A0` | anonymous:no-strings | pure-helper |  |
| 004033b0 | `sub_4033B0` | anonymous:no-strings | pure-helper |  |
| 004033c0 | `sub_4033C0` | anonymous:no-strings | pure-helper |  |
| 004033d0 | `sub_4033D0` | anonymous:no-strings | pure-helper |  |
| 004033e0 | `sub_4033E0` | anonymous:no-strings | pure-helper |  |
| 004033f0 | `sub_4033F0` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403410 | `sub_403410` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 00403430 | `sub_403430` | anonymous:no-strings | pure-helper |  |
| 00403440 | `sub_403440` | anonymous:no-strings | pure-helper |  |
| 00403450 | `sub_403450` | anonymous:no-strings | pure-helper |  |
| 00403460 | `sub_403460` | anonymous:no-strings | pure-helper |  |
| 00403470 | `sub_403470` | anonymous:no-strings | pure-helper |  |
| 00403480 | `sub_403480` | anonymous:no-strings | pure-helper |  |
| 00403490 | `sub_403490` | anonymous:no-strings | pure-helper |  |
| 004034a0 | `sub_4034A0` | anonymous:no-strings | pure-helper |  |
| 004034b0 | `sub_4034B0` | anonymous:no-strings | pure-helper |  |
| 004034c0 | `sub_4034C0` | anonymous:no-strings | pure-helper |  |
| 004034d0 | `sub_4034D0` | anonymous:no-strings | pure-helper | IAT:RegisterWindowMessageA |
| 004034f0 | `___std_parallel_algorithms_hw_threads@0` | named-other | pure-helper |  |
| 00403580 | `___std_parallel_algorithms_hw_threads@0_0` | named-other | pure-helper |  |
| 00403610 | `___std_parallel_algorithms_hw_threads@0_1` | named-other | pure-helper |  |
| 004036a0 | `___std_parallel_algorithms_hw_threads@0_2` | named-other | pure-helper |  |
| 00403730 | `___std_parallel_algorithms_hw_threads@0_3` | named-other | pure-helper |  |
| 004037c0 | `___std_parallel_algorithms_hw_threads@0_4` | named-other | pure-helper |  |
| 00403850 | `___std_parallel_algorithms_hw_threads@0_5` | named-other | pure-helper |  |
| 004038e0 | `___std_parallel_algorithms_hw_threads@0_6` | named-other | pure-helper |  |
| 00403970 | `___std_parallel_algorithms_hw_threads@0_7` | named-other | pure-helper |  |
| 00403a00 | `___std_parallel_algorithms_hw_threads@0_8` | named-other | pure-helper |  |
| 00403a90 | `___std_parallel_algorithms_hw_threads@0_9` | named-other | pure-helper |  |
| 00403b20 | `___std_parallel_algorithms_hw_threads@0_10` | named-other | pure-helper |  |
| 00403bb0 | `___std_parallel_algorithms_hw_threads@0_11` | named-other | pure-helper |  |
| 00403c40 | `___std_parallel_algorithms_hw_threads@0_12` | named-other | pure-helper |  |
| 00403cd0 | `___std_parallel_algorithms_hw_threads@0_13` | named-other | pure-helper |  |
| 00403d60 | `___std_parallel_algorithms_hw_threads@0_14` | named-other | pure-helper |  |
| 00403df0 | `___std_parallel_algorithms_hw_threads@0_15` | named-other | pure-helper |  |
| 00403e80 | `___std_parallel_algorithms_hw_threads@0_16` | named-other | pure-helper |  |
| 00403f10 | `___std_parallel_algorithms_hw_threads@0_17` | named-other | pure-helper |  |
| 00403fa0 | `___std_parallel_algorithms_hw_threads@0_18` | named-other | pure-helper |  |
| 00404030 | `___std_parallel_algorithms_hw_threads@0_19` | named-other | pure-helper |  |
| 004040c0 | `___std_parallel_algorithms_hw_threads@0_20` | named-other | pure-helper |  |
| 00404150 | `sub_404150` | anonymous:no-strings | pure-helper |  |
| 00404160 | `sub_404160` | anonymous:no-strings | pure-helper | IAT:TlsAlloc,RegisterWindowMessageA; ->413c90 |
| 00404460 | `___std_parallel_algorithms_hw_threads@0_21` | named-other | pure-helper |  |
| 004044f0 | `___std_parallel_algorithms_hw_threads@0_22` | named-other | pure-helper |  |
| 00404580 | `___std_parallel_algorithms_hw_threads@0_23` | named-other | pure-helper |  |
| 00404610 | `___std_parallel_algorithms_hw_threads@0_24` | named-other | pure-helper |  |
| 004046a0 | `___std_parallel_algorithms_hw_threads@0_25` | named-other | pure-helper |  |
| 00404730 | `___std_parallel_algorithms_hw_threads@0_26` | named-other | pure-helper |  |
| 004047c0 | `___std_parallel_algorithms_hw_threads@0_27` | named-other | pure-helper |  |
| 00404850 | `___std_parallel_algorithms_hw_threads@0_28` | named-other | pure-helper |  |
| 004048e0 | `___std_parallel_algorithms_hw_threads@0_29` | named-other | pure-helper |  |
| 00404970 | `___std_parallel_algorithms_hw_threads@0_30` | named-other | pure-helper |  |
| 00404a00 | `___std_parallel_algorithms_hw_threads@0_31` | named-other | pure-helper |  |
| 00404a90 | `___std_parallel_algorithms_hw_threads@0_32` | named-other | pure-helper |  |
| 00404b20 | `___std_parallel_algorithms_hw_threads@0_33` | named-other | pure-helper |  |
| 00404bb0 | `___std_parallel_algorithms_hw_threads@0_34` | named-other | pure-helper |  |
| 00404c40 | `___std_parallel_algorithms_hw_threads@0_35` | named-other | pure-helper |  |
| 00404cd0 | `___std_parallel_algorithms_hw_threads@0_36` | named-other | pure-helper |  |
| 00404d60 | `___std_parallel_algorithms_hw_threads@0_37` | named-other | pure-helper |  |
| 00404df0 | `___std_parallel_algorithms_hw_threads@0_38` | named-other | pure-helper |  |
| 00404e80 | `___std_parallel_algorithms_hw_threads@0_39` | named-other | pure-helper |  |
| 00404f10 | `___std_parallel_algorithms_hw_threads@0_40` | named-other | pure-helper |  |
| 00404fa0 | `___std_parallel_algorithms_hw_threads@0_41` | named-other | pure-helper |  |
| 00405030 | `___std_parallel_algorithms_hw_threads@0_42` | named-other | pure-helper |  |
| 004050c0 | `___std_parallel_algorithms_hw_threads@0_43` | named-other | pure-helper |  |
| 00405150 | `___std_parallel_algorithms_hw_threads@0_44` | named-other | pure-helper |  |
| 004051e0 | `___std_parallel_algorithms_hw_threads@0_45` | named-other | pure-helper |  |
| 00405270 | `___std_parallel_algorithms_hw_threads@0_46` | named-other | pure-helper |  |
| 00405300 | `___std_parallel_algorithms_hw_threads@0_47` | named-other | pure-helper |  |
| 00405390 | `___std_parallel_algorithms_hw_threads@0_48` | named-other | pure-helper |  |
| 00405420 | `___std_parallel_algorithms_hw_threads@0_49` | named-other | pure-helper |  |
| 004054b0 | `___std_parallel_algorithms_hw_threads@0_50` | named-other | pure-helper |  |
| 00405540 | `___std_parallel_algorithms_hw_threads@0_51` | named-other | pure-helper |  |
| 004055d0 | `___std_parallel_algorithms_hw_threads@0_52` | named-other | pure-helper |  |
| 00405660 | `___std_parallel_algorithms_hw_threads@0_53` | named-other | pure-helper |  |
| 004056f0 | `___std_parallel_algorithms_hw_threads@0_54` | named-other | pure-helper |  |
| 00405780 | `___std_parallel_algorithms_hw_threads@0_55` | named-other | pure-helper |  |
| 00405810 | `___std_parallel_algorithms_hw_threads@0_56` | named-other | pure-helper |  |
| 004058a0 | `___std_parallel_algorithms_hw_threads@0_57` | named-other | pure-helper |  |
| 00405930 | `___std_parallel_algorithms_hw_threads@0_58` | named-other | pure-helper |  |
| 004059c0 | `___std_parallel_algorithms_hw_threads@0_59` | named-other | pure-helper |  |
| 00405a50 | `___std_parallel_algorithms_hw_threads@0_60` | named-other | pure-helper |  |
| 00405ae0 | `___std_parallel_algorithms_hw_threads@0_61` | named-other | pure-helper |  |
| 00405b70 | `___std_parallel_algorithms_hw_threads@0_62` | named-other | pure-helper |  |
| 00405c00 | `___std_parallel_algorithms_hw_threads@0_63` | named-other | pure-helper |  |
| 00405c90 | `___std_parallel_algorithms_hw_threads@0_64` | named-other | pure-helper |  |
| 00405d20 | `___std_parallel_algorithms_hw_threads@0_65` | named-other | pure-helper |  |
| 00405db0 | `___std_parallel_algorithms_hw_threads@0_66` | named-other | pure-helper |  |
| 00405e40 | `___std_parallel_algorithms_hw_threads@0_67` | named-other | pure-helper |  |
| 00405ed0 | `___std_parallel_algorithms_hw_threads@0_68` | named-other | pure-helper |  |
| 00405f60 | `___std_parallel_algorithms_hw_threads@0_69` | named-other | pure-helper |  |
| 00405ff0 | `___std_parallel_algorithms_hw_threads@0_70` | named-other | pure-helper |  |
| 00406080 | `___std_parallel_algorithms_hw_threads@0_71` | named-other | pure-helper |  |
| 00406110 | `___std_parallel_algorithms_hw_threads@0_72` | named-other | pure-helper |  |
| 004061a0 | `___std_parallel_algorithms_hw_threads@0_73` | named-other | pure-helper |  |
| 00406230 | `___std_parallel_algorithms_hw_threads@0_74` | named-other | pure-helper |  |
| 004062c0 | `___std_parallel_algorithms_hw_threads@0_75` | named-other | pure-helper |  |
| 00406350 | `___std_parallel_algorithms_hw_threads@0_76` | named-other | pure-helper |  |
| 004063e0 | `___std_parallel_algorithms_hw_threads@0_77` | named-other | pure-helper |  |
| 00406470 | `___std_parallel_algorithms_hw_threads@0_78` | named-other | pure-helper |  |
| 00406500 | `___std_parallel_algorithms_hw_threads@0_79` | named-other | pure-helper |  |
| 00406590 | `sub_406590` | anonymous:no-strings | pure-helper |  |
| 00407430 | `___std_parallel_algorithms_hw_threads@0_80` | named-other | pure-helper |  |
| 004074c0 | `___std_parallel_algorithms_hw_threads@0_81` | named-other | pure-helper |  |
| 00407550 | `___std_parallel_algorithms_hw_threads@0_82` | named-other | pure-helper |  |
| 004075e0 | `___std_parallel_algorithms_hw_threads@0_83` | named-other | pure-helper |  |
| 00407670 | `___std_parallel_algorithms_hw_threads@0_84` | named-other | pure-helper |  |
| 00407700 | `___std_parallel_algorithms_hw_threads@0_85` | named-other | pure-helper |  |
| 00407790 | `___std_parallel_algorithms_hw_threads@0_86` | named-other | pure-helper |  |
| 00407820 | `___std_parallel_algorithms_hw_threads@0_87` | named-other | pure-helper |  |
| 004078b0 | `___std_parallel_algorithms_hw_threads@0_88` | named-other | pure-helper |  |
| 00407940 | `___std_parallel_algorithms_hw_threads@0_89` | named-other | pure-helper |  |
| 004079d0 | `___std_parallel_algorithms_hw_threads@0_90` | named-other | pure-helper |  |
| 00407a60 | `___std_parallel_algorithms_hw_threads@0_91` | named-other | pure-helper |  |
| 00407af0 | `___std_parallel_algorithms_hw_threads@0_92` | named-other | pure-helper |  |
| 00407b80 | `___std_parallel_algorithms_hw_threads@0_93` | named-other | pure-helper |  |
| 00407c10 | `___std_parallel_algorithms_hw_threads@0_94` | named-other | pure-helper |  |
| 00407ca0 | `sub_407CA0` | anonymous:no-strings | pure-helper |  |
| 00407ce0 | `sub_407CE0` | anonymous:no-strings | pure-helper |  |
| 00407cec | `sub_407CEC` | anonymous:no-strings | pure-helper |  |
| 00407cf8 | `sub_407CF8` | anonymous:no-strings | pure-helper |  |
| 00407d04 | `sub_407D04` | anonymous:no-strings | pure-helper |  |
| 00407d1a | `sub_407D1A` | anonymous:no-strings | pure-helper |  |
| 00407d26 | `sub_407D26` | anonymous:no-strings | pure-helper |  |
| 00407d3c | `sub_407D3C` | anonymous:no-strings | pure-helper |  |
| 00407d48 | `sub_407D48` | anonymous:no-strings | pure-helper |  |
| 00407d56 | `sub_407D56` | anonymous:no-strings | pure-helper |  |
| 00407d61 | `sub_407D61` | anonymous:no-strings | pure-helper | IAT:InitializeSListHead |
| 00407d6d | `??__E_afxInitAppState@@YAXXZ` | library:cpp-other | library |  |
| 00407d90 | `sub_407D90` | anonymous:no-strings | pure-helper |  |
| 00407e10 | `sub_407E10` | anonymous:no-strings | pure-helper | ->413c90 |
| 00407eb0 | `sub_407EB0` | anonymous:other-strings | pure-helper | ->407e10,4081ff |
| 00408810 | `sub_408810` | anonymous:other-strings | pure-helper | ->412350,4118f0 |
| 00409260 | `sub_409260` | anonymous:other-strings | pure-helper | ->426e70,4257d0 |
| 0040a5a0 | `sub_40A5A0` | anonymous:other-strings | pure-helper | ->426e70,4257d0 |
| 0040b240 | `sub_40B240` | product | pure-helper | ->426d70,425600 |
| 0040bc80 | `sub_40BC80` | anonymous:no-strings | pure-helper |  |
| 0040bd60 | `sub_40BD60` | anonymous:other-strings | pure-helper | ->413b80,40be10 |
| 0040c220 | `sub_40C220` | anonymous:no-strings | pure-helper | ->413550 |
| 0040c300 | `sub_40C300` | anonymous:no-strings | pure-helper | ->40c980,411760 |
| 0040c440 | `sub_40C440` | anonymous:no-strings | pure-helper | ->40bd60,40c46a |
| 0040c800 | `sub_40C800` | anonymous:no-strings | pure-helper | ->40c6a0,40c800 |
| 0040c980 | `sub_40C980` | anonymous:no-strings | pure-helper |  |
| 0040c9d0 | `sub_40C9D0` | anonymous:no-strings | pure-helper | ->413550 |
| 0040caa0 | `sub_40CAA0` | anonymous:no-strings | pure-helper | ->4132e0,413550 |
| 0040cca0 | `sub_40CCA0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 0040cd80 | `sub_40CD80` | anonymous:no-strings | pure-helper | ->407d90,40c220 |
| 0040d150 | `sub_40D150` | anonymous:no-strings | pure-helper | ->40c300,40c300 |
| 004111b0 | `sub_4111B0` | product | pure-helper | ->40a7f0,427460 |
| 00411350 | `@_guard_check_icall_nop@4` | named-other | pure-helper |  |
| 00411370 | `sub_411370` | anonymous:no-strings | pure-helper | ->4116a0,411760 |
| 00411590 | `sub_411590` | anonymous:no-strings | pure-helper | ->4117a0,413d50 |
| 004115f0 | `sub_4115F0` | anonymous:no-strings | pure-helper | ->40bc80 |
| 00411670 | `sub_411670` | anonymous:no-strings | pure-helper | ->40bc80 |
| 004116a0 | `sub_4116A0` | anonymous:no-strings | pure-helper | ->40b240 |
| 00411730 | `sub_411730` | anonymous:no-strings | pure-helper | ->40b240 |
| 00411760 | `sub_411760` | anonymous:no-strings | pure-helper | ->411813,411813 |
| 00411a50 | `sub_411A50` | anonymous:no-strings | pure-helper |  |
| 00411a90 | `sub_411A90` | anonymous:no-strings | pure-helper |  |
| 00411ad0 | `sub_411AD0` | anonymous:no-strings | pure-helper |  |
| 00411b10 | `sub_411B10` | library:json | library | ->413070,412930 |
| 004125c0 | `sub_4125C0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00412660 | `sub_412660` | library:stl | library |  |
| 00412670 | `sub_412670` | anonymous:no-strings | pure-helper |  |
| 004126d0 | `sub_4126D0` | anonymous:no-strings | pure-helper | ->411760 |
| 00412740 | `sub_412740` | anonymous:no-strings | pure-helper | ->40bd60 |
| 004127b0 | `sub_4127B0` | anonymous:no-strings | pure-helper | ->40bd60,412930 |
| 00412930 | `sub_412930` | anonymous:no-strings | pure-helper | ->412993,40b240 |
| 00412b00 | `sub_412B00` | anonymous:no-strings | pure-helper |  |
| 00412b60 | `sub_412B60` | anonymous:no-strings | pure-helper |  |
| 00412b70 | `sub_412B70` | anonymous:no-strings | pure-helper |  |
| 00412b80 | `sub_412B80` | anonymous:no-strings | pure-helper |  |
| 00412bb0 | `sub_412BB0` | anonymous:no-strings | pure-helper |  |
| 00412bf0 | `sub_412BF0` | anonymous:no-strings | pure-helper | IAT:FindResourceW,LoadResource,LockResource |
| 00412da0 | `sub_412DA0` | anonymous:no-strings | pure-helper | IAT:WideCharToMultiByte; ->412c30,4139f0 |
| 00412e80 | `sub_412E80` | anonymous:no-strings | pure-helper | ->412da0,412efd |
| 00413070 | `sub_413070` | anonymous:no-strings | pure-helper | ->412f20 |
| 004130d0 | `sub_4130D0` | anonymous:no-strings | pure-helper | ->413550,413186 |
| 00413280 | `sub_413280` | anonymous:no-strings | pure-helper | ->413130 |
| 004132e0 | `sub_4132E0` | anonymous:no-strings | pure-helper | ->413280 |
| 00413360 | `nullsub_8` | anonymous:no-strings | pure-helper | ->4133f5,4133f5 |
| 004134e0 | `sub_4134E0` | library:stl | library | ->4135cc,4135cc |
| 00413680 | `sub_413680` | anonymous:no-strings | pure-helper | ->413550,413c90 |
| 00413740 | `sub_413740` | anonymous:no-strings | pure-helper | ->4136e0,4139f0 |
| 004138c0 | `unknown_libname_86` | anonymous:no-strings | pure-helper | ->413c90,413b80 |
| 004139a0 | `sub_4139A0` | anonymous:no-strings | pure-helper | ->413c90,4139a0 |
| 00413af0 | `sub_413AF0` | anonymous:no-strings | pure-helper |  |
| 00413b80 | `sub_413B80` | anonymous:no-strings | pure-helper |  |
| 00413c20 | `sub_413C20` | anonymous:no-strings | pure-helper | ->413c20 |
| 00413c70 | `sub_413C70` | anonymous:no-strings | pure-helper | ->413c30 |
| 00413c90 | `sub_413C90` | anonymous:no-strings | pure-helper |  |
| 00413d10 | `sub_413D10` | anonymous:no-strings | pure-helper |  |
| 00413d50 | `sub_413D50` | anonymous:no-strings | pure-helper | ->411350 |
| 00413e40 | `sub_413E40` | anonymous:other-strings | pure-helper | ->4149d0,414260 |
| 00414a90 | `sub_414A90` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00414b44 | `nullsub_9` | anonymous:no-strings | pure-helper | ->411b10,413070 |
| 00414e60 | `sub_414E60` | anonymous:no-strings | pure-helper | ->415240 |
| 00414ef0 | `sub_414EF0` | anonymous:no-strings | pure-helper | ->415100,414fb6 |
| 00415240 | `sub_415240` | anonymous:no-strings | pure-helper |  |
| 00415290 | `sub_415290` | anonymous:no-strings | pure-helper | ->415240 |
| 004152c0 | `sub_4152C0` | anonymous:no-strings | pure-helper |  |
| 00415300 | `sub_415300` | anonymous:no-strings | pure-helper |  |
| 00415310 | `sub_415310` | anonymous:no-strings | pure-helper | ->415240 |
| 004153f0 | `sub_4153F0` | anonymous:no-strings | pure-helper |  |
| 004154a0 | `sub_4154A0` | anonymous:other-strings | sync-thread | IAT:InitializeCriticalSection,CreateEventA; ->418080,4159d0 |
| 004159d0 | `sub_4159D0` | anonymous:no-strings | sync-thread | IAT:CreateEventA,QueryPerformanceFrequency; ->4153f0,4153f0 |
| 00415ac0 | `sub_415AC0` | anonymous:no-strings | pure-helper | ->415b00 |
| 00415b00 | `sub_415B00` | anonymous:no-strings | sync-thread | IAT:SetEvent,CloseHandle,GetCurrentThreadId; ->4162c0,4154a0 |
| 00415d70 | `sub_415D70` | anonymous:no-strings | pure-helper |  |
| 00415d90 | `sub_415D90` | product | sync-thread | IAT:GetTickCount,SetEvent,ReleaseMutex; ->415e30,415d90 |
| 00416260 | `sub_416260` | anonymous:no-strings | pure-helper |  |
| 004162c0 | `sub_4162C0` | anonymous:no-strings | pure-helper | IAT:CloseHandle; ->4153f0,413550 |
| 00416640 | `sub_416640` | anonymous:no-strings | pure-helper | ->416670 |
| 00416670 | `sub_416670` | anonymous:other-strings | pure-helper | IAT:CloseHandle,DeleteCriticalSection; ->416d40,415b00 |
| 004167a0 | `sub_4167A0` | product | sync-thread | IAT:GetCurrentThreadId,OpenMutexA,CloseHandle; ->416d03,413550 |
| 00416fe0 | `sub_416FE0` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,SetEvent; ->417610,417057 |
| 004171a0 | `StartAddress` | named-other | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,Sleep; ->417206,415e30 |
| 00417414 | `sub_417414` | anonymous:no-strings | pure-helper | ->4174a0 |
| 004174a0 | `sub_4174A0` | library:stl | library | ->417501,41751f |
| 00417610 | `sub_417610` | anonymous:no-strings | pure-helper | ->417690,417721 |
| 00417740 | `sub_417740` | anonymous:no-strings | pure-helper | ->413550,413310 |
| 00417860 | `sub_417860` | anonymous:no-strings | pure-helper | IAT:SwitchToThread,Sleep; ->4179e6 |
| 00417a90 | `sub_417A90` | anonymous:other-strings | file-io|sync-thread | IAT:GetTickCount,WaitForSingleObject,SwitchToThread; ->418080,413550 |
| 004189f0 | `sub_4189F0` | anonymous:no-strings | pure-helper | ->418af4 |
| 00418af0 | `nullsub_10` | anonymous:no-strings | pure-helper | ->418b0e,418b48 |
| 00418cc0 | `sub_418CC0` | anonymous:no-strings | pure-helper | ->418c20,413550 |
| 00418d30 | `sub_418D30` | anonymous:no-strings | pure-helper | ->418db9,413280 |
| 00418f50 | `sub_418F50` | anonymous:no-strings | pure-helper |  |
| 00418f70 | `sub_418F70` | anonymous:other-strings | pure-helper | ->413550,41bbb0 |
| 00419760 | `sub_419760` | anonymous:other-strings | pure-helper | ->4197ae,419848 |
| 004199f0 | `sub_4199F0` | library:json | library | ->419abb,419afe |
| 0041adf0 | `sub_41ADF0` | library:json | library | ->41af70,41af1c |
| 0041af70 | `sub_41AF70` | library:json | library | ->413550,41b110 |
| 0041b2c0 | `sub_41B2C0` | anonymous:other-strings | pure-helper | ->419760,41bb00 |
| 0041ba70 | `sub_41BA70` | anonymous:no-strings | pure-helper | ->417300,41bc40 |
| 0041bd4c | `sub_41BD4C` | anonymous:no-strings | pure-helper | ->4174a0 |
| 0041bde0 | `sub_41BDE0` | anonymous:no-strings | pure-helper |  |
| 0041be60 | `sub_41BE60` | anonymous:no-strings | pure-helper | ->41bec1,41bec1 |
| 0041c330 | `sub_41C330` | anonymous:no-strings | pure-helper | ->41cd90 |
| 0041c3b0 | `sub_41C3B0` | anonymous:no-strings | pure-helper | ->41c5e0,41d200 |
| 0041c5c0 | `sub_41C5C0` | anonymous:no-strings | pure-helper |  |
| 0041c5e0 | `sub_41C5E0` | anonymous:no-strings | pure-helper | ->41c710,41cd90 |
| 0041c710 | `sub_41C710` | anonymous:no-strings | pure-helper | ->41c5e0 |
| 0041c7a0 | `sub_41C7A0` | anonymous:other-strings | pure-helper | ->41cd90,413420 |
| 0041c9d0 | `sub_41C9D0` | anonymous:no-strings | pure-helper | ->413550,41c830 |
| 0041cab0 | `sub_41CAB0` | anonymous:no-strings | pure-helper |  |
| 0041cad0 | `sub_41CAD0` | library:json | library | ->413550,413550 |
| 0041cb60 | `sub_41CB60` | anonymous:no-strings | pure-helper |  |
| 0041cb90 | `?default_error_condition@error_category@std@@UBE?AVerror_condition@2@H@Z` | library:std | library |  |
| 0041cbb0 | `sub_41CBB0` | anonymous:no-strings | pure-helper |  |
| 0041cc10 | `sub_41CC10` | anonymous:no-strings | pure-helper |  |
| 0041cc50 | `unknown_libname_2` | anonymous:no-strings | pure-helper |  |
| 0041cc70 | `sub_41CC70` | library:stl | library | ->41cdb9,41cdde |
| 0041ce20 | `sub_41CE20` | anonymous:no-strings | pure-helper | ->41ce47 |
| 0041ced0 | `sub_41CED0` | anonymous:no-strings | pure-helper |  |
| 0041cf40 | `sub_41CF40` | anonymous:no-strings | pure-helper |  |
| 0041cf60 | `sub_41CF60` | anonymous:no-strings | pure-helper |  |
| 0041cf80 | `?do_widen@?$ctype@D@std@@MBEDD@Z` | library:std | library |  |
| 0041cf90 | `sub_41CF90` | anonymous:no-strings | pure-helper |  |
| 0041cfb0 | `?do_narrow@?$ctype@D@std@@MBEDDD@Z` | library:std | library |  |
| 0041cfc0 | `sub_41CFC0` | library:stl | library | ->41d4f0 |
| 0041d0a0 | `sub_41D0A0` | anonymous:no-strings | pure-helper |  |
| 0041d170 | `sub_41D170` | anonymous:no-strings | pure-helper |  |
| 0041d1f0 | `sub_41D1F0` | anonymous:no-strings | pure-helper | ->41d2b1,41d36e |
| 0041d3b0 | `sub_41D3B0` | anonymous:no-strings | pure-helper |  |
| 0041d3e0 | `sub_41D3E0` | library:stl | library | ->413c20 |
| 0041d570 | `sub_41D570` | anonymous:no-strings | pure-helper | ->41d530 |
| 0041d590 | `sub_41D590` | anonymous:no-strings | pure-helper |  |
| 0041d5a0 | `sub_41D5A0` | anonymous:no-strings | pure-helper | ->41d590 |
| 0041d5d0 | `sub_41D5D0` | library:json | library | ->41d5a0,41d4f0 |
| 0041d680 | `??1?$CAtlArray@PAXV?$CElementTraits@PAX@ATL@@@ATL@@QAE@XZ` | library:atl | library | ->41d712,41d4f0 |
| 0041d8a0 | `sub_41D8A0` | library:json | library | ->41d4f0 |
| 0041d990 | `sub_41D990` | library:json | library | ->41d5f0,41daca |
| 0041db90 | `sub_41DB90` | anonymous:no-strings | pure-helper | ->41f2d0,41dc0a |
| 0041dc50 | `sub_41DC50` | anonymous:no-strings | pure-helper | ->41d9d0,41db90 |
| 0041dcd0 | `sub_41DCD0` | anonymous:no-strings | pure-helper |  |
| 0041dd20 | `sub_41DD20` | anonymous:no-strings | pure-helper | ->41ddbc,41de31 |
| 0041dea0 | `sub_41DEA0` | library:json | library | ->413550,413680 |
| 0041dfb0 | `sub_41DFB0` | library:json | library | ->41ecc0,41ecc0 |
| 0041e0b0 | `sub_41E0B0` | library:json | library | ->41ed40,41ed40 |
| 0041e2b0 | `sub_41E2B0` | library:json | library | ->41ee20,41d4f0 |
| 0041e430 | `sub_41E430` | library:json | library | ->41d4f0 |
| 0041e550 | `sub_41E550` | anonymous:no-strings | pure-helper | ->41f790,41e5c7 |
| 0041e6e0 | `sub_41E6E0` | anonymous:no-strings | pure-helper | ->41f0c0 |
| 0041e730 | `sub_41E730` | anonymous:no-strings | pure-helper | ->41f790,41e7a7 |
| 0041e8a0 | `sub_41E8A0` | anonymous:no-strings | pure-helper | ->41f0c0 |
| 0041e8f0 | `sub_41E8F0` | anonymous:no-strings | pure-helper | ->41f0c0 |
| 0041e940 | `sub_41E940` | anonymous:no-strings | pure-helper | ->41e4b0,41e550 |
| 0041e970 | `sub_41E970` | anonymous:other-strings | pure-helper | ->41d9d0,41ea36 |
| 0041ea50 | `sub_41EA50` | anonymous:no-strings | pure-helper | ->41f0c0,41ec52 |
| 0041ef20 | `sub_41EF20` | anonymous:no-strings | pure-helper | ->41ef8e,41d690 |
| 0041efc0 | `sub_41EFC0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 0041f0c0 | `sub_41F0C0` | anonymous:no-strings | pure-helper | ->41f040,41f11f |
| 0041f140 | `sub_41F140` | anonymous:no-strings | pure-helper | ->41f3c0,412660 |
| 0041f250 | `sub_41F250` | anonymous:no-strings | pure-helper | ->41f2d0 |
| 0041f270 | `sub_41F270` | anonymous:no-strings | pure-helper | ->41f270,41db90 |
| 0041f480 | `sub_41F480` | anonymous:no-strings | pure-helper | ->41f1e0,41f4bb |
| 0041f6d0 | `sub_41F6D0` | anonymous:no-strings | pure-helper |  |
| 0041f730 | `sub_41F730` | anonymous:no-strings | pure-helper |  |
| 0041f790 | `sub_41F790` | anonymous:no-strings | pure-helper | ->41f790,41fe80 |
| 0041fa00 | `sub_41FA00` | anonymous:no-strings | pure-helper | ->41ff60,41d7d0 |
| 0041ff40 | `sub_41FF40` | anonymous:no-strings | pure-helper |  |
| 0041ff60 | `sub_41FF60` | anonymous:no-strings | pure-helper |  |
| 0041ff80 | `sub_41FF80` | anonymous:no-strings | pure-helper | ->41db90 |
| 0041ffc0 | `sub_41FFC0` | library:stl | library | ->420013,420013 |
| 004202e0 | `sub_4202E0` | anonymous:no-strings | pure-helper | ->420310 |
| 00420310 | `sub_420310` | anonymous:no-strings | pure-helper | ->415310 |
| 004203c0 | `sub_4203C0` | anonymous:no-strings | pure-helper |  |
| 00420400 | `sub_420400` | anonymous:no-strings | pure-helper | ->420446,4203c0 |
| 004204a0 | `sub_4204A0` | library:json | library | ->4203c0,413550 |
| 00420af0 | `sub_420AF0` | anonymous:no-strings | pure-helper | ->4227a0 |
| 00420b80 | `sub_420B80` | anonymous:no-strings | pure-helper |  |
| 00420bb0 | `sub_420BB0` | library:json | library | ->413550,420c00 |
| 00421060 | `sub_421060` | anonymous:no-strings | pure-helper |  |
| 004210c0 | `sub_4210C0` | library:json | library | ->413550,413550 |
| 00421aa0 | `sub_421AA0` | anonymous:no-strings | pure-helper | ->413420,4248a0 |
| 00421b00 | `sub_421B00` | anonymous:no-strings | pure-helper | ->4117a0,413070 |
| 00421b70 | `sub_421B70` | anonymous:no-strings | pure-helper | ->4252d0,413070 |
| 00421c20 | `sub_421C20` | anonymous:no-strings | pure-helper | ->413280 |
| 00421c50 | `sub_421C50` | anonymous:other-strings | pure-helper | ->41efc0,422060 |
| 004221e0 | `sub_4221E0` | anonymous:no-strings | pure-helper | ->4243c0,4242f0 |
| 004227a0 | `sub_4227A0` | anonymous:no-strings | pure-helper | ->4227ed,41c5e0 |
| 00422a70 | `nullsub_1` | anonymous:no-strings | pure-helper |  |
| 00422a80 | `UserMathErrorFunction` | named-other | pure-helper |  |
| 00422a90 | `sub_422A90` | anonymous:no-strings | pure-helper |  |
| 00422b00 | `sub_422B00` | anonymous:no-strings | pure-helper | ->4236f0,422bab |
| 00422be0 | `sub_422BE0` | anonymous:no-strings | pure-helper | ->41c5c0,422c8d |
| 00422cc0 | `sub_422CC0` | anonymous:no-strings | pure-helper |  |
| 00422cf0 | `sub_422CF0` | anonymous:no-strings | pure-helper |  |
| 00422d00 | `sub_422D00` | anonymous:no-strings | pure-helper |  |
| 00422d10 | `sub_422D10` | anonymous:no-strings | pure-helper |  |
| 00422d20 | `sub_422D20` | anonymous:no-strings | pure-helper | ->420af0 |
| 00422dc0 | `sub_422DC0` | anonymous:no-strings | pure-helper | ->4227a0 |
| 00422df0 | `sub_422DF0` | anonymous:no-strings | pure-helper |  |
| 00422e70 | `sub_422E70` | anonymous:no-strings | pure-helper |  |
| 00422f00 | `sub_422F00` | anonymous:other-strings | pure-helper | ->413c70,423910 |
| 004232f0 | `sub_4232F0` | anonymous:other-strings | pure-helper | ->423d30,413c70 |
| 00423370 | `sub_423370` | anonymous:other-strings | pure-helper | ->423d30,413c70 |
| 004233f0 | `sub_4233F0` | anonymous:other-strings | pure-helper | ->423d30,413c70 |
| 00423470 | `sub_423470` | anonymous:other-strings | pure-helper | ->423d30,413c70 |
| 004236f0 | `sub_4236F0` | anonymous:no-strings | pure-helper |  |
| 00423710 | `sub_423710` | anonymous:no-strings | pure-helper |  |
| 00423740 | `sub_423740` | anonymous:no-strings | pure-helper | ->413550 |
| 00423780 | `sub_423780` | anonymous:no-strings | pure-helper | ->413550 |
| 004237c0 | `sub_4237C0` | anonymous:no-strings | pure-helper | ->413550 |
| 00423800 | `sub_423800` | anonymous:no-strings | pure-helper |  |
| 00423810 | `sub_423810` | anonymous:no-strings | pure-helper |  |
| 00423820 | `sub_423820` | anonymous:no-strings | pure-helper | ->423867,4238df |
| 00423d30 | `sub_423D30` | anonymous:other-strings | pure-helper | ->423d6e,423e17 |
| 004242f0 | `sub_4242F0` | anonymous:no-strings | pure-helper | ->424344 |
| 004243c0 | `sub_4243C0` | anonymous:no-strings | pure-helper | ->41cd90,424464 |
| 004244b0 | `sub_4244B0` | anonymous:no-strings | pure-helper |  |
| 00424500 | `unknown_libname_3` | anonymous:no-strings | pure-helper |  |
| 00424520 | `sub_424520` | anonymous:no-strings | pure-helper | ->41d200,424646 |
| 00424870 | `sub_424870` | anonymous:no-strings | pure-helper | ->424946,424961 |
| 00424a40 | `sub_424A40` | anonymous:no-strings | pure-helper | ->424ad7,424b7b |
| 00424ba0 | `sub_424BA0` | anonymous:no-strings | pure-helper | ->424c37,424cf8 |
| 00424e90 | `sub_424E90` | library:json | library | ->424f22,424500 |
| 004252b2 | `sub_4252B2` | anonymous:no-strings | pure-helper | ->422df0,422d90 |
| 00425410 | `sub_425410` | anonymous:no-strings | pure-helper | ->425440 |
| 00425440 | `sub_425440` | anonymous:no-strings | pure-helper |  |
| 004254a0 | `sub_4254A0` | anonymous:no-strings | pure-helper |  |
| 00425500 | `sub_425500` | anonymous:no-strings | pure-helper |  |
| 004255b0 | `sub_4255B0` | anonymous:no-strings | pure-helper | ->429310 |
| 00425600 | `sub_425600` | anonymous:no-strings | pure-helper |  |
| 00425670 | `sub_425670` | anonymous:other-strings | pure-helper | ->425915,425915 |
| 00425dc0 | `sub_425DC0` | anonymous:no-strings | pure-helper |  |
| 00425e10 | `sub_425E10` | anonymous:no-strings | pure-helper | ->425e40 |
| 00425e40 | `sub_425E40` | anonymous:no-strings | pure-helper | ->425f10 |
| 00425ef0 | `sub_425EF0` | anonymous:no-strings | pure-helper | ->4257d0 |
| 00425f90 | `sub_425F90` | anonymous:no-strings | pure-helper | ->426430 |
| 00426000 | `sub_426000` | anonymous:no-strings | pure-helper | ->426037,4257d0 |
| 00426070 | `sub_426070` | anonymous:no-strings | pure-helper | ->4260a7,4257d0 |
| 004260e0 | `sub_4260E0` | anonymous:no-strings | pure-helper | ->425c00,4261c8 |
| 00426430 | `sub_426430` | anonymous:no-strings | pure-helper |  |
| 00426490 | `sub_426490` | anonymous:other-strings | pure-helper | ->425670,427c50 |
| 00426520 | `sub_426520` | anonymous:no-strings | pure-helper | ->42654f,4257d0 |
| 00426590 | `sub_426590` | anonymous:no-strings | pure-helper | ->4265be,4257d0 |
| 00426600 | `sub_426600` | anonymous:no-strings | pure-helper |  |
| 00426680 | `sub_426680` | anonymous:no-strings | pure-helper | ->425e40 |
| 004266b0 | `sub_4266B0` | anonymous:other-strings | pure-helper | ->425670,425600 |
| 00426750 | `sub_426750` | anonymous:no-strings | pure-helper | ->42677f,4257d0 |
| 00426800 | `sub_426800` | anonymous:no-strings | pure-helper | ->42682e,4257d0 |
| 00426870 | `sub_426870` | anonymous:no-strings | pure-helper |  |
| 004268f0 | `sub_4268F0` | anonymous:no-strings | pure-helper | ->425e40 |
| 00426920 | `sub_426920` | anonymous:other-strings | pure-helper | ->425670,425600 |
| 00426a70 | `sub_426A70` | anonymous:no-strings | pure-helper | ->426a9e,4257d0 |
| 00426ae0 | `sub_426AE0` | anonymous:no-strings | pure-helper |  |
| 00426b60 | `sub_426B60` | anonymous:no-strings | pure-helper | ->425e40 |
| 00426b90 | `sub_426B90` | anonymous:other-strings | pure-helper | ->425670,425600 |
| 00426c30 | `sub_426C30` | anonymous:no-strings | pure-helper | ->426c5f,4257d0 |
| 00426ce0 | `sub_426CE0` | anonymous:no-strings | pure-helper | ->426d0e,4257d0 |
| 00426d50 | `sub_426D50` | anonymous:no-strings | pure-helper |  |
| 00426d70 | `sub_426D70` | anonymous:no-strings | pure-helper |  |
| 00426de0 | `sub_426DE0` | anonymous:no-strings | pure-helper | ->425e40 |
| 00426e70 | `sub_426E70` | anonymous:no-strings | pure-helper | ->4257d0 |
| 00426ec0 | `sub_426EC0` | anonymous:no-strings | pure-helper | ->426e70,4257d0 |
| 00426ee0 | `sub_426EE0` | anonymous:no-strings | pure-helper | ->4257d0,426f2a |
| 00427410 | `sub_427410` | anonymous:no-strings | pure-helper |  |
| 00427460 | `sub_427460` | anonymous:no-strings | pure-helper |  |
| 00427660 | `sub_427660` | anonymous:no-strings | pure-helper | ->427690 |
| 00427690 | `sub_427690` | anonymous:no-strings | pure-helper | ->427760,4286c0 |
| 00427760 | `sub_427760` | anonymous:no-strings | pure-helper | ->425f10 |
| 004277e0 | `sub_4277E0` | anonymous:other-strings | pure-helper | ->427760,4278b0 |
| 004278b0 | `sub_4278B0` | anonymous:no-strings | pure-helper | ->427760,427972 |
| 00427a20 | `sub_427A20` | anonymous:no-strings | pure-helper | ->427da0 |
| 00427b30 | `sub_427B30` | anonymous:no-strings | pure-helper | ->427760,427ce0 |
| 00427c50 | `sub_427C50` | anonymous:no-strings | pure-helper | ->425600,425600 |
| 00427ce0 | `sub_427CE0` | anonymous:no-strings | pure-helper | ->427ce7 |
| 00427da0 | `sub_427DA0` | anonymous:no-strings | pure-helper | ->427ee2,413c20 |
| 00428000 | `sub_428000` | anonymous:other-strings | pure-helper | ->427f10,427f10 |
| 00428120 | `sub_428120` | anonymous:other-strings | pure-helper | ->427f10,428181 |
| 004281c0 | `sub_4281C0` | anonymous:other-strings | pure-helper | ->427f10,427f10 |
| 00428230 | `sub_428230` | anonymous:other-strings | pure-helper | ->427f10 |
| 00428260 | `sub_428260` | anonymous:other-strings | pure-helper | ->42828e,4282a7 |
| 004283d0 | `sub_4283D0` | anonymous:no-strings | pure-helper |  |
| 00428400 | `sub_428400` | anonymous:other-strings | pure-helper | ->428427,4257d0 |
| 00428480 | `sub_428480` | anonymous:other-strings | pure-helper | ->4284a3,4257d0 |
| 00428500 | `sub_428500` | anonymous:no-strings | pure-helper | ->4281c0,4257d0 |
| 00428540 | `sub_428540` | anonymous:other-strings | pure-helper | ->428563,4257d0 |
| 004285c0 | `sub_4285C0` | anonymous:no-strings | pure-helper |  |
| 004285d0 | `sub_4285D0` | anonymous:no-strings | pure-helper |  |
| 004285e0 | `sub_4285E0` | anonymous:no-strings | pure-helper |  |
| 004285f0 | `sub_4285F0` | anonymous:no-strings | pure-helper | ->4286c0 |
| 00428620 | `sub_428620` | anonymous:no-strings | pure-helper |  |
| 00428630 | `sub_428630` | anonymous:no-strings | pure-helper |  |
| 00428650 | `sub_428650` | anonymous:no-strings | pure-helper |  |
| 004286c0 | `sub_4286C0` | anonymous:no-strings | pure-helper |  |
| 00428730 | `sub_428730` | anonymous:no-strings | pure-helper | ->4287d0 |
| 00428760 | `sub_428760` | anonymous:no-strings | pure-helper |  |
| 004287d0 | `sub_4287D0` | anonymous:no-strings | pure-helper |  |
| 00428840 | `sub_428840` | anonymous:no-strings | pure-helper | ->4288e0 |
| 00428870 | `sub_428870` | anonymous:no-strings | pure-helper |  |
| 004288e0 | `sub_4288E0` | anonymous:no-strings | pure-helper |  |
| 00428950 | `sub_428950` | anonymous:no-strings | pure-helper | ->428a20 |
| 00428980 | `sub_428980` | anonymous:no-strings | pure-helper |  |
| 00428990 | `sub_428990` | anonymous:no-strings | pure-helper |  |
| 00428a20 | `sub_428A20` | anonymous:no-strings | pure-helper |  |
| 00428a90 | `sub_428A90` | anonymous:other-strings | pure-helper | ->428b4a,428bab |
| 00428e90 | `sub_428E90` | anonymous:no-strings | pure-helper | ->425e40 |
| 00428ec0 | `sub_428EC0` | anonymous:other-strings | pure-helper | ->428f5a,428fbb |
| 004292c0 | `sub_4292C0` | anonymous:no-strings | pure-helper | ->41d590 |
| 004292f0 | `sub_4292F0` | anonymous:other-strings | pure-helper | ->4292c0,413c20 |
| 00429610 | `sub_429610` | anonymous:other-strings | pure-helper | ->42968e,42968e |
| 0042a1b0 | `sub_42A1B0` | anonymous:no-strings | pure-helper |  |
| 0042a350 | `sub_42A350` | anonymous:other-strings | pure-helper | IAT:MultiByteToWideChar; ->42b2c0,42b260 |
| 0042b100 | `sub_42B100` | anonymous:no-strings | pure-helper | ->42b1a0,412660 |
| 0042b190 | `sub_42B190` | anonymous:no-strings | pure-helper | ->42b260,42b1f2 |
| 0042b260 | `sub_42B260` | anonymous:no-strings | pure-helper | ->42b2ee,42b324 |
| 0042b350 | `sub_42B350` | anonymous:no-strings | pure-helper | ->42b401 |
| 0042b400 | `nullsub_11` | anonymous:no-strings | pure-helper | ->42b41d,42b45d |
| 0042b967 | `sub_42B967` | anonymous:other-strings | pure-helper | ->42c3a0,4117a0 |
| 0042c0d8 | `sub_42C0D8` | anonymous:no-strings | pure-helper |  |
| 0042c0f0 | `sub_42C0F0` | anonymous:no-strings | pure-helper | ->42c460 |
| 0042c110 | `sub_42C110` | anonymous:no-strings | pure-helper | ->413c30,42c216 |
| 0042c560 | `sub_42C560` | anonymous:no-strings | pure-helper | ->4579e0 |
| 0042c5c0 | `sub_42C5C0` | anonymous:no-strings | pure-helper |  |
| 0042c5d0 | `sub_42C5D0` | anonymous:no-strings | file-io | IAT:CreateFileW,GetFileSizeEx,CloseHandle; ->42b610,42dd20 |
| 0042dc60 | `sub_42DC60` | anonymous:no-strings | pure-helper | ->42f350 |
| 0042dd20 | `sub_42DD20` | anonymous:other-strings | pure-helper | IAT:MultiByteToWideChar,LCMapStringW; ->42ef80,4303d0 |
| 0042e6f0 | `sub_42E6F0` | anonymous:no-strings | pure-helper |  |
| 0042e750 | `sub_42E750` | anonymous:other-strings | pure-helper | IAT:WideCharToMultiByte; ->42e9e8,42e7f0 |
| 0042ebf0 | `sub_42EBF0` | anonymous:no-strings | pure-helper |  |
| 0042ec40 | `sub_42EC40` | anonymous:no-strings | pure-helper | ->42efe0,42f3f0 |
| 0042ece0 | `sub_42ECE0` | anonymous:no-strings | pure-helper | ->42f950 |
| 0042ed60 | `sub_42ED60` | anonymous:no-strings | pure-helper | ->42f150,412660 |
| 0042ee00 | `sub_42EE00` | anonymous:no-strings | pure-helper | ->42dd20,4301d0 |
| 0042eeb8 | `nullsub_12` | anonymous:no-strings | pure-helper | ->411b10,430310 |
| 0042ef20 | `nullsub_13` | anonymous:no-strings | pure-helper | ->411b10,413550 |
| 0042ef80 | `sub_42EF80` | anonymous:no-strings | pure-helper |  |
| 0042efc0 | `sub_42EFC0` | anonymous:no-strings | pure-helper | ->412660,42f0c4 |
| 0042f200 | `sub_42F200` | anonymous:no-strings | pure-helper | ->42f950 |
| 0042f290 | `sub_42F290` | anonymous:no-strings | pure-helper | ->42f3f0,42f950 |
| 0042f2d0 | `sub_42F2D0` | anonymous:no-strings | pure-helper | ->42dd20 |
| 0042f350 | `sub_42F350` | anonymous:no-strings | pure-helper | ->42f350,430570 |
| 0042f3a0 | `sub_42F3A0` | anonymous:no-strings | pure-helper | ->42fa00,42fc30 |
| 0042f9c0 | `sub_42F9C0` | anonymous:no-strings | pure-helper | ->42fa63,42fac2 |
| 0042fc1a | `sub_42FC1A` | anonymous:no-strings | pure-helper | ->42fc66,42fcb5 |
| 0042fe00 | `sub_42FE00` | library:stl | library | ->430030,42fe5b |
| 00430030 | `sub_430030` | anonymous:no-strings | pure-helper | ->41ff60,4300b0 |
| 00430190 | `sub_430190` | anonymous:no-strings | pure-helper | ->430250,430250 |
| 004303a0 | `_wmemset` | named-other | pure-helper | ->430468,430468 |
| 00430540 | `sub_430540` | anonymous:no-strings | pure-helper | ->413550 |
| 00430570 | `sub_430570` | anonymous:no-strings | pure-helper |  |
| 004305d0 | `sub_4305D0` | library:stl | library | ->430570 |
| 00430600 | `sub_430600` | anonymous:no-strings | pure-helper |  |
| 004306d0 | `sub_4306D0` | anonymous:no-strings | pure-helper | ->430830,430830 |
| 00430c20 | `sub_430C20` | anonymous:no-strings | pure-helper | ->4322b0,42ebf0 |
| 00431090 | `sub_431090` | anonymous:no-strings | pure-helper | ->4305e0,43113c |
| 004311c0 | `sub_4311C0` | anonymous:no-strings | pure-helper |  |
| 00431270 | `sub_431270` | anonymous:other-strings | pure-helper | ->412930,412930 |
| 004315c0 | `sub_4315C0` | anonymous:no-strings | pure-helper |  |
| 00431650 | `sub_431650` | anonymous:other-strings | pure-helper | ->42ef80,42ef30 |
| 00432250 | `sub_432250` | anonymous:no-strings | pure-helper | ->42efe0 |
| 004322b0 | `sub_4322B0` | anonymous:no-strings | pure-helper | ->4315c0,4323b1 |
| 00432660 | `sub_432660` | anonymous:no-strings | pure-helper | ->42efe0,4315c0 |
| 00432810 | `sub_432810` | anonymous:no-strings | pure-helper |  |
| 00432840 | `sub_432840` | anonymous:no-strings | pure-helper | ->436ea0,455e00 |
| 00433d90 | `sub_433D90` | anonymous:no-strings | pure-helper | ->436280 |
| 00433e00 | `sub_433E00` | anonymous:other-strings | pure-helper | ->430c20,430c20 |
| 00434910 | `sub_434910` | anonymous:no-strings | pure-helper | ->413550,435da0 |
| 00434f30 | `sub_434F30` | product | pure-helper | IAT:SystemTimeToFileTime; ->4351b0,4351e7 |
| 00435cc0 | `sub_435CC0` | anonymous:no-strings | pure-helper | ->4369e0 |
| 00435d40 | `sub_435D40` | anonymous:no-strings | pure-helper |  |
| 00435d50 | `sub_435D50` | anonymous:no-strings | pure-helper | ->436740,436810 |
| 00435d90 | `sub_435D90` | anonymous:no-strings | pure-helper | ->435e1b,435e51 |
| 00435f10 | `sub_435F10` | anonymous:no-strings | pure-helper | ->433e00,435fe4 |
| 00436070 | `sub_436070` | anonymous:no-strings | pure-helper | ->4369e0 |
| 00436100 | `sub_436100` | anonymous:no-strings | pure-helper | ->4369e0 |
| 00436120 | `sub_436120` | anonymous:no-strings | pure-helper |  |
| 00436160 | `sub_436160` | anonymous:no-strings | pure-helper |  |
| 004361c0 | `sub_4361C0` | anonymous:no-strings | pure-helper | ->433e00 |
| 00436260 | `sub_436260` | anonymous:no-strings | pure-helper |  |
| 00436280 | `sub_436280` | anonymous:no-strings | pure-helper | ->436280,415240 |
| 00436410 | `sub_436410` | anonymous:no-strings | pure-helper | ->412930,4364e9 |
| 00436de0 | `sub_436DE0` | anonymous:no-strings | pure-helper | ->4372d0,437360 |
| 00437780 | `sub_437780` | anonymous:no-strings | pure-helper |  |
| 004377a0 | `sub_4377A0` | anonymous:no-strings | pure-helper | ->415240 |
| 004377c0 | `sub_4377C0` | library:stl | library | ->437816,437816 |
| 00437ce0 | `sub_437CE0` | anonymous:no-strings | pure-helper | ->432550,413550 |
| 004381b0 | `sub_4381B0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00438240 | `sub_438240` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 004382a0 | `sub_4382A0` | anonymous:no-strings | pure-helper | ->432250,413420 |
| 00438390 | `sub_438390` | anonymous:no-strings | pure-helper | ->4380f0,4381b0 |
| 00438440 | `sub_438440` | library:json | library | ->43849f,43849f |
| 00438b70 | `sub_438B70` | anonymous:no-strings | pure-helper |  |
| 00438c00 | `sub_438C00` | anonymous:no-strings | pure-helper | ->438440,438440 |
| 00438e80 | `sub_438E80` | anonymous:other-strings | pure-helper | ->438c30,438c30 |
| 00439de0 | `sub_439DE0` | anonymous:no-strings | pure-helper | ->43c1c0 |
| 00439e30 | `sub_439E30` | anonymous:other-strings | file-io | IAT:CreateFileW,GetFileSizeEx,ReadFile; ->430c20,430c20 |
| 0043c0b0 | `sub_43C0B0` | anonymous:no-strings | pure-helper | ->43c14f,43c185 |
| 0043c1c0 | `sub_43C1C0` | anonymous:no-strings | pure-helper | ->439e30,43c294 |
| 0043c320 | `sub_43C320` | anonymous:no-strings | pure-helper | ->4315c0 |
| 0043c3c0 | `sub_43C3C0` | anonymous:no-strings | pure-helper | ->4315c0 |
| 0043c3f0 | `sub_43C3F0` | anonymous:no-strings | pure-helper | ->439e30,43c4e1 |
| 0043c844 | `sub_43C844` | anonymous:no-strings | pure-helper | ->43c863,43c8a0 |
| 0043d320 | `sub_43D320` | anonymous:no-strings | pure-helper | ->438e80,438e80 |
| 0043d3f0 | `sub_43D3F0` | anonymous:no-strings | pure-helper | ->438e80,438e80 |
| 0043d480 | `sub_43D480` | anonymous:no-strings | pure-helper | ->429310 |
| 0043d4a0 | `sub_43D4A0` | anonymous:no-strings | pure-helper | ->4257d0 |
| 0043d500 | `sub_43D500` | anonymous:no-strings | pure-helper | ->43d4a0,455e00 |
| 0043d580 | `sub_43D580` | anonymous:no-strings | pure-helper | ->455e00 |
| 0043d640 | `sub_43D640` | anonymous:no-strings | pure-helper | ->4257d0,43d6db |
| 0043d710 | `sub_43D710` | library:json | library | ->425ef0,43d7c9 |
| 0043dbd0 | `sub_43DBD0` | product | pure-helper | ->42b610,43dce9 |
| 0043fa90 | `sub_43FA90` | anonymous:no-strings | pure-helper | ->42b610 |
| 0043fab0 | `sub_43FAB0` | anonymous:no-strings | pure-helper | ->42b610 |
| 0043faf0 | `sub_43FAF0` | anonymous:no-strings | file-io | IAT:CreateFileW,GetFileSizeEx,ReadFile; ->455e00,43cc20 |
| 0043fe90 | `sub_43FE90` | anonymous:other-strings | pure-helper | ->4407e0,4408c0 |
| 004407e0 | `sub_4407E0` | anonymous:no-strings | pure-helper | ->440950,4408c0 |
| 004408c0 | `sub_4408C0` | anonymous:no-strings | pure-helper | ->43faf0 |
| 00440950 | `sub_440950` | anonymous:no-strings | pure-helper | ->43faf0 |
| 004409e0 | `sub_4409E0` | anonymous:no-strings | pure-helper | ->43faf0 |
| 00440a10 | `sub_440A10` | anonymous:no-strings | pure-helper | ->43faf0 |
| 00440a40 | `sub_440A40` | anonymous:no-strings | pure-helper | ->413c30 |
| 00440a60 | `sub_440A60` | anonymous:no-strings | pure-helper | ->412930,440b0e |
| 00440fa0 | `sub_440FA0` | anonymous:no-strings | pure-helper | ->43faf0 |
| 00441040 | `sub_441040` | anonymous:no-strings | pure-helper | ->43faf0,440d50 |
| 004411a0 | `sub_4411A0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 004412c0 | `sub_4412C0` | anonymous:other-strings | pure-helper | ->413550,413550 |
| 00441690 | `sub_441690` | anonymous:no-strings | pure-helper |  |
| 004416f0 | `sub_4416F0` | product | pure-helper | ->4257d0,44181b |
| 00441d60 | `sub_441D60` | anonymous:other-strings | pure-helper | ->4310d0,413550 |
| 004424e0 | `sub_4424E0` | anonymous:no-strings | pure-helper | ->413550 |
| 004425b0 | `sub_4425B0` | anonymous:no-strings | pure-helper | ->413d50,413d50 |
| 004428b0 | `sub_4428B0` | anonymous:other-strings | pure-helper | ->4424e0,4444b0 |
| 00444190 | `sub_444190` | anonymous:no-strings | pure-helper | ->4425b0,444200 |
| 00444200 | `sub_444200` | anonymous:no-strings | pure-helper | ->415240,415240 |
| 00444370 | `sub_444370` | anonymous:no-strings | pure-helper | ->413420,4450f0 |
| 004444b0 | `sub_4444B0` | anonymous:no-strings | pure-helper | ->444190,444d50 |
| 00444580 | `sub_444580` | anonymous:no-strings | pure-helper | ->444890,444710 |
| 004445e0 | `sub_4445E0` | anonymous:no-strings | pure-helper |  |
| 004445f0 | `sub_4445F0` | anonymous:no-strings | pure-helper | ->444f80 |
| 00444680 | `sub_444680` | anonymous:no-strings | pure-helper | ->444f80 |
| 004446a0 | `sub_4446A0` | anonymous:no-strings | pure-helper | ->444190 |
| 004446d0 | `sub_4446D0` | anonymous:no-strings | pure-helper | ->44475f,4447fb |
| 004450f0 | `sub_4450F0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 004451a0 | `sub_4451A0` | anonymous:no-strings | pure-helper | ->444190,4452b9 |
| 00445380 | `sub_445380` | anonymous:no-strings | pure-helper |  |
| 004453b0 | `sub_4453B0` | anonymous:no-strings | pure-helper |  |
| 004453d0 | `sub_4453D0` | anonymous:no-strings | pure-helper | ->445380,413420 |
| 004455a0 | `sub_4455A0` | anonymous:no-strings | pure-helper | ->455e00,4455c9 |
| 00445730 | `sub_445730` | anonymous:other-strings | pure-helper | ->4221e0,424870 |
| 00445b20 | `sub_445B20` | anonymous:no-strings | pure-helper | ->445ce0,445ce0 |
| 00445ce0 | `sub_445CE0` | anonymous:no-strings | pure-helper | ->449600,413d50 |
| 00446910 | `sub_446910` | anonymous:no-strings | pure-helper | ->4444b0,4408c0 |
| 00446ff0 | `sub_446FF0` | anonymous:no-strings | pure-helper | ->4456a0,445610 |
| 00447090 | `sub_447090` | anonymous:no-strings | pure-helper | ->4456a0,4456a0 |
| 00447140 | `sub_447140` | anonymous:no-strings | pure-helper | ->445610,4455a0 |
| 004476c0 | `sub_4476C0` | product | pure-helper | ->413550,413420 |
| 00448900 | `sub_448900` | anonymous:no-strings | pure-helper | ->413d50,413d50 |
| 00448a30 | `sub_448A30` | anonymous:no-strings | pure-helper | ->44bff0,44c070 |
| 00449220 | `sub_449220` | anonymous:other-strings | pure-helper | ->413550 |
| 00449310 | `sub_449310` | anonymous:no-strings | pure-helper | ->44be90,44bb70 |
| 00449600 | `sub_449600` | anonymous:no-strings | pure-helper |  |
| 004496a0 | `sub_4496A0` | anonymous:no-strings | pure-helper | ->4476c0 |
| 00449810 | `sub_449810` | anonymous:no-strings | pure-helper | ->449870,4476c0 |
| 00449c70 | `sub_449C70` | anonymous:other-strings | pure-helper | ->4496a0,44b0a0 |
| 0044afc0 | `sub_44AFC0` | anonymous:no-strings | pure-helper | ->448900,43c0b0 |
| 0044b350 | `sub_44B350` | anonymous:no-strings | pure-helper |  |
| 0044b550 | `sub_44B550` | anonymous:no-strings | pure-helper | ->44ba20,412660 |
| 0044b5b0 | `sub_44B5B0` | anonymous:no-strings | pure-helper | ->44d9f0,44d420 |
| 0044b5f0 | `sub_44B5F0` | anonymous:no-strings | pure-helper | ->44bf20,412660 |
| 0044b6a0 | `sub_44B6A0` | anonymous:no-strings | pure-helper | ->44c290,41c5e0 |
| 0044b850 | `sub_44B850` | anonymous:no-strings | pure-helper |  |
| 0044b880 | `sub_44B880` | anonymous:no-strings | pure-helper | ->44d980 |
| 0044b900 | `sub_44B900` | anonymous:no-strings | pure-helper | ->44b350 |
| 0044b990 | `sub_44B990` | anonymous:no-strings | pure-helper | ->445b20,44ba64 |
| 0044baf0 | `sub_44BAF0` | anonymous:no-strings | pure-helper | ->430570 |
| 0044bb70 | `sub_44BB70` | anonymous:no-strings | pure-helper | ->4315c0,44bc22 |
| 0044bd40 | `sub_44BD40` | anonymous:no-strings | pure-helper | ->448a30,44be1a |
| 0044be90 | `sub_44BE90` | anonymous:no-strings | pure-helper | ->4425b0,44bf66 |
| 0044bff0 | `sub_44BFF0` | anonymous:no-strings | pure-helper | ->44e7e0 |
| 0044c070 | `sub_44C070` | anonymous:no-strings | pure-helper | ->44e8c0 |
| 0044c0f0 | `sub_44C0F0` | anonymous:no-strings | pure-helper | ->44e9a0 |
| 0044c170 | `sub_44C170` | anonymous:no-strings | pure-helper | ->44ea40 |
| 0044c200 | `sub_44C200` | anonymous:no-strings | pure-helper | ->43faf0 |
| 0044c290 | `sub_44C290` | anonymous:no-strings | pure-helper | ->43faf0 |
| 0044c320 | `sub_44C320` | anonymous:no-strings | pure-helper | ->44d980 |
| 0044c340 | `sub_44C340` | anonymous:no-strings | pure-helper |  |
| 0044c380 | `sub_44C380` | anonymous:no-strings | pure-helper | ->44b350 |
| 0044c3b0 | `sub_44C3B0` | anonymous:no-strings | pure-helper |  |
| 0044c3f0 | `sub_44C3F0` | anonymous:no-strings | pure-helper | ->445b20 |
| 0044c490 | `sub_44C490` | anonymous:no-strings | pure-helper | ->445bd0 |
| 0044c4c0 | `sub_44C4C0` | anonymous:no-strings | pure-helper | ->430570 |
| 0044c4f0 | `sub_44C4F0` | anonymous:no-strings | pure-helper |  |
| 0044c530 | `sub_44C530` | anonymous:no-strings | pure-helper | ->4315c0 |
| 0044c560 | `sub_44C560` | anonymous:no-strings | pure-helper |  |
| 0044c5a0 | `sub_44C5A0` | anonymous:no-strings | pure-helper |  |
| 0044c600 | `sub_44C600` | anonymous:no-strings | pure-helper | ->448a30 |
| 0044c6a0 | `sub_44C6A0` | anonymous:no-strings | pure-helper | ->448a30 |
| 0044c6d0 | `sub_44C6D0` | anonymous:no-strings | pure-helper |  |
| 0044c710 | `sub_44C710` | anonymous:no-strings | pure-helper | ->4425b0 |
| 0044c7b0 | `sub_44C7B0` | anonymous:no-strings | pure-helper | ->4425b0 |
| 0044c7e0 | `sub_44C7E0` | anonymous:no-strings | pure-helper |  |
| 0044c820 | `sub_44C820` | anonymous:no-strings | pure-helper | ->44e7e0 |
| 0044c850 | `sub_44C850` | anonymous:no-strings | pure-helper |  |
| 0044c890 | `sub_44C890` | anonymous:no-strings | pure-helper | ->44e8c0 |
| 0044c8c0 | `sub_44C8C0` | anonymous:no-strings | pure-helper | ->44e9a0 |
| 0044c970 | `sub_44C970` | anonymous:no-strings | pure-helper | ->44ea40 |
| 0044c9a0 | `sub_44C9A0` | anonymous:no-strings | pure-helper |  |
| 0044c9e0 | `sub_44C9E0` | anonymous:no-strings | pure-helper | ->43faf0 |
| 0044ca10 | `sub_44CA10` | anonymous:no-strings | pure-helper | ->43faf0 |
| 0044ca40 | `sub_44CA40` | anonymous:no-strings | pure-helper | ->44cb25 |
| 0044cb20 | `sub_44CB20` | anonymous:no-strings | pure-helper | ->44cb3f,44cb7c |
| 0044d410 | `nullsub_17` | anonymous:no-strings | pure-helper | ->412660,44d4ad |
| 0044e028 | `nullsub_18` | anonymous:no-strings | pure-helper | ->44e046,44e092 |
| 0044e360 | `sub_44E360` | anonymous:no-strings | pure-helper | ->44e37f,44e3cb |
| 0044e7e0 | `sub_44E7E0` | anonymous:no-strings | pure-helper |  |
| 0044e8c0 | `sub_44E8C0` | anonymous:no-strings | pure-helper |  |
| 0044e9a0 | `sub_44E9A0` | anonymous:no-strings | pure-helper | ->44f190,44f190 |
| 0044ea40 | `sub_44EA40` | anonymous:no-strings | pure-helper | ->44f190,44f190 |
| 0044f040 | `sub_44F040` | anonymous:no-strings | pure-helper |  |
| 0044f120 | `sub_44F120` | anonymous:no-strings | pure-helper | ->44f040 |
| 0044f150 | `sub_44F150` | anonymous:no-strings | pure-helper |  |
| 0044f190 | `sub_44F190` | anonymous:no-strings | pure-helper | ->44f040 |
| 0044f210 | `sub_44F210` | anonymous:other-strings | pure-helper | ->44f190,44f28c |
| 0044fd40 | `sub_44FD40` | anonymous:no-strings | pure-helper |  |
| 0044fd90 | `sub_44FD90` | anonymous:no-strings | pure-helper | ->4501b0,4501b0 |
| 00450052 | `sub_450052` | anonymous:no-strings | pure-helper | ->44ff73,411bb0 |
| 004500ca | `sub_4500CA` | anonymous:no-strings | pure-helper | ->450019 |
| 004500da | `sub_4500DA` | anonymous:no-strings | pure-helper | ->412660 |
| 00450140 | `sub_450140` | anonymous:no-strings | pure-helper |  |
| 004501b0 | `sub_4501B0` | anonymous:no-strings | pure-helper | ->40d150,40d150 |
| 00450340 | `sub_450340` | anonymous:no-strings | pure-helper | ->4502f0 |
| 00450410 | `sub_450410` | anonymous:no-strings | pure-helper | ->467d60 |
| 004504c0 | `sub_4504C0` | anonymous:no-strings | pure-helper | ->450340,450340 |
| 00450930 | `sub_450930` | anonymous:no-strings | pure-helper | ->4504c0 |
| 004509b0 | `sub_4509B0` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00450af0 | `sub_450AF0` | anonymous:no-strings | pure-helper | ->450d5d,481180 |
| 00450fd0 | `sub_450FD0` | anonymous:no-strings | pure-helper |  |
| 00451040 | `sub_451040` | anonymous:no-strings | pure-helper | ->44bff0,44c070 |
| 00451b40 | `sub_451B40` | anonymous:no-strings | pure-helper | ->467d60 |
| 00451b70 | `sub_451B70` | anonymous:no-strings | pure-helper | ->467d60,451bd4 |
| 00451d10 | `sub_451D10` | anonymous:no-strings | pure-helper | ->467d60 |
| 00451d30 | `sub_451D30` | anonymous:no-strings | pure-helper | ->43faf0 |
| 00451dd0 | `sub_451DD0` | anonymous:no-strings | pure-helper | ->43faf0,451f19 |
| 00452270 | `sub_452270` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00452310 | `sub_452310` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00452420 | `sub_452420` | anonymous:no-strings | pure-helper | ->452452,450930 |
| 00452840 | `sub_452840` | anonymous:no-strings | pure-helper | ->451b40,467d60 |
| 00453560 | `sub_453560` | anonymous:no-strings | pure-helper | ->467d60,4536a8 |
| 00453710 | `sub_453710` | anonymous:no-strings | pure-helper | ->4315c0,453846 |
| 00453cc0 | `sub_453CC0` | anonymous:no-strings | pure-helper | ->453d20,453dd0 |
| 00453d50 | `sub_453D50` | anonymous:no-strings | pure-helper | ->4450f0 |
| 00453dd0 | `sub_453DD0` | anonymous:no-strings | pure-helper | ->44afc0 |
| 00453df0 | `sub_453DF0` | anonymous:no-strings | pure-helper |  |
| 00453e00 | `sub_453E00` | anonymous:no-strings | pure-helper | ->44afc0 |
| 00453e20 | `sub_453E20` | anonymous:no-strings | pure-helper |  |
| 00453e40 | `sub_453E40` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00453f00 | `sub_453F00` | anonymous:no-strings | pure-helper |  |
| 00453f30 | `sub_453F30` | anonymous:no-strings | pure-helper | ->4550d0,4550d0 |
| 004543a0 | `sub_4543A0` | anonymous:no-strings | pure-helper |  |
| 004543e0 | `sub_4543E0` | anonymous:no-strings | pure-helper | ->4301d0,4300b0 |
| 004544d0 | `sub_4544D0` | anonymous:other-strings | registry-config | IAT:RegOpenKeyExW,RegCloseKey; ->4548e0,454560 |
| 004546b0 | `sub_4546B0` | anonymous:no-strings | pure-helper | IAT:ExpandEnvironmentStringsW; ->455080,455100 |
| 00454790 | `sub_454790` | anonymous:other-strings | pure-helper | IAT:GetEnvironmentVariableW; ->455080,4301d0 |
| 00454860 | `sub_454860` | anonymous:no-strings | pure-helper | IAT:GetFileAttributesW |
| 004548e0 | `sub_4548E0` | anonymous:no-strings | pure-helper |  |
| 00454940 | `sub_454940` | anonymous:other-strings | pure-helper | ->454200,454040 |
| 00454f77 | `sub_454F77` | anonymous:no-strings | pure-helper | ->44baf0,430570 |
| 00455080 | `sub_455080` | anonymous:no-strings | pure-helper | ->4551d0 |
| 004550d0 | `sub_4550D0` | anonymous:no-strings | pure-helper | ->455590 |
| 00455100 | `sub_455100` | anonymous:no-strings | pure-helper | ->4301d0,430570 |
| 00455170 | `sub_455170` | anonymous:no-strings | pure-helper |  |
| 00455240 | `nullsub_19` | anonymous:other-strings | pure-helper | ->412660,4556c0 |
| 004556c0 | `sub_4556C0` | anonymous:no-strings | pure-helper | ->455a30 |
| 00455760 | `sub_455760` | anonymous:no-strings | pure-helper | ->455b60,430570 |
| 00455cd0 | `sub_455CD0` | anonymous:no-strings | pure-helper | ->4300b0,4301d0 |
| 00455e50 | `sub_455E50` | anonymous:no-strings | pure-helper |  |
| 00455eb0 | `sub_455EB0` | anonymous:no-strings | pure-helper |  |
| 00455f20 | `sub_455F20` | anonymous:no-strings | pure-helper | ->45606f,4560b7 |
| 004573bc | `nullsub_20` | anonymous:other-strings | pure-helper | ->4579e0,457160 |
| 00457a70 | `sub_457A70` | anonymous:other-strings | pure-helper | ->457aee,457aee |
| 00457ec0 | `sub_457EC0` | anonymous:other-strings | pure-helper | ->418f70,413550 |
| 00458900 | `sub_458900` | anonymous:other-strings | pure-helper | ->4113e0,413070 |
| 00459810 | `sub_459810` | anonymous:other-strings | pure-helper | IAT:GetVolumeInformationA,GetVersion; ->459864,413550 |
| 00459c80 | `sub_459C80` | anonymous:other-strings | pure-helper | ->483a10,413550 |
| 0045a870 | `sub_45A870` | anonymous:other-strings | pure-helper | ->45a870,413550 |
| 0045acc0 | `sub_45ACC0` | product | registry-config | IAT:RegOpenKeyExA,RegQueryValueExA,RegCloseKey |
| 0045ad40 | `sub_45AD40` | anonymous:other-strings | file-io | IAT:GetUserNameA,GetModuleFileNameA,PathFindFileNameA; ->45acc0,45acc0 |
| 0045af00 | `sub_45AF00` | anonymous:other-strings | pure-helper | IAT:InitializeSecurityDescriptor,SetSecurityDescriptorDacl,ConvertStringSecurityDescriptorToSecurityDescriptorA; ->45acc0,45acc0 |
| 0045b090 | `sub_45B090` | anonymous:other-strings | pure-helper | ->413c70,413550 |
| 0045b2e0 | `sub_45B2E0` | anonymous:no-strings | pure-helper | ->407d90,413550 |
| 0045b410 | `sub_45B410` | anonymous:no-strings | pure-helper | ->45b56b,45b594 |
| 0045d090 | `sub_45D090` | anonymous:no-strings | pure-helper | ->45d2e0,45d0c9 |
| 0045d3d0 | `sub_45D3D0` | anonymous:no-strings | pure-helper |  |
| 0045d4e0 | `sub_45D4E0` | anonymous:no-strings | sync-thread | IAT:InitializeCriticalSection |
| 0045d5d0 | `sub_45D5D0` | anonymous:other-strings | ui-window|sync-thread | IAT:CloseHandle,DeleteCriticalSection,EnterCriticalSection; ->45edb0,45f750 |
| 0045e494 | `sub_45E494` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 0045e6f0 | `sub_45E6F0` | anonymous:no-strings | pure-helper | ->45b410 |
| 0045e9b0 | `sub_45E9B0` | anonymous:no-strings | pure-helper |  |
| 0045ed80 | `sub_45ED80` | anonymous:no-strings | pure-helper |  |
| 0045edb0 | `sub_45EDB0` | product | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,GetTickCount; ->45f750,45ed80 |
| 0045f160 | `sub_45F160` | product | ui-window|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,SetEvent; ->45f750,45f750 |
| 0045f94c | `sub_45F94C` | anonymous:other-strings | registry-config | IAT:CloseHandle,RegOpenKeyExA,RegQueryValueExA; ->4174a0,45fa33 |
| 0045fbf0 | `sub_45FBF0` | product | registry-config | IAT:RegOpenKeyExA,RegQueryValueExA,RegCloseKey; ->413550 |
| 0045fd80 | `sub_45FD80` | anonymous:other-strings | registry-config | IAT:RegOpenKeyExA,RegQueryValueExA,RegCloseKey; ->413550 |
| 0045fec0 | `sub_45FEC0` | anonymous:no-strings | pure-helper |  |
| 0045ff20 | `sub_45FF20` | anonymous:no-strings | pure-helper | ->45fec0,460e50 |
| 004600a0 | `sub_4600A0` | anonymous:other-strings | pure-helper | IAT:StrCmpNIA; ->413550,413550 |
| 004602e0 | `sub_4602E0` | anonymous:no-strings | pure-helper | IAT:StrStrIA,StrCmpNIA; ->413420,4600d0 |
| 004605ea | `sub_4605EA` | anonymous:no-strings | pure-helper | ->4606b5,413550 |
| 00460ce0 | `sub_460CE0` | anonymous:no-strings | pure-helper | ->412930,460a70 |
| 00461270 | `sub_461270` | anonymous:no-strings | pure-helper | ->461990,41d200 |
| 00461330 | `sub_461330` | anonymous:no-strings | pure-helper | ->462040 |
| 00461410 | `sub_461410` | anonymous:no-strings | pure-helper | ->461497,413280 |
| 00461510 | `sub_461510` | anonymous:no-strings | pure-helper |  |
| 00461550 | `sub_461550` | anonymous:no-strings | pure-helper | ->462a70,4626c0 |
| 00461990 | `sub_461990` | anonymous:no-strings | pure-helper | ->461a2d,461b34 |
| 00461c20 | `sub_461C20` | anonymous:no-strings | pure-helper | ->463090,462db0 |
| 00461ce0 | `sub_461CE0` | anonymous:no-strings | pure-helper | ->461d06,461d06 |
| 00462460 | `sub_462460` | anonymous:no-strings | pure-helper | ->4624a0,462720 |
| 00462660 | `sub_462660` | anonymous:no-strings | pure-helper |  |
| 004626c0 | `sub_4626C0` | anonymous:no-strings | pure-helper | ->462ac0,463aa0 |
| 00462a20 | `sub_462A20` | anonymous:no-strings | pure-helper |  |
| 00462a70 | `sub_462A70` | anonymous:no-strings | pure-helper | ->462b40 |
| 00462ac0 | `sub_462AC0` | library:stl | library |  |
| 00462ad0 | `sub_462AD0` | anonymous:no-strings | pure-helper | ->412660 |
| 00462c00 | `sub_462C00` | anonymous:no-strings | pure-helper |  |
| 00462c10 | `sub_462C10` | anonymous:no-strings | pure-helper | ->462c45,462c45 |
| 00462db0 | `sub_462DB0` | anonymous:other-strings | pure-helper | ->463f50,4642e0 |
| 00462fc0 | `sub_462FC0` | anonymous:no-strings | pure-helper |  |
| 00462ff0 | `sub_462FF0` | anonymous:no-strings | pure-helper | ->463021,463021 |
| 00463090 | `sub_463090` | anonymous:no-strings | pure-helper | ->4630d6,463478 |
| 00463840 | `sub_463840` | anonymous:no-strings | pure-helper | ->463925,463942 |
| 00463e50 | `sub_463E50` | anonymous:no-strings | pure-helper | ->462b40 |
| 00463eb0 | `sub_463EB0` | anonymous:no-strings | pure-helper |  |
| 00463ef0 | `sub_463EF0` | anonymous:no-strings | pure-helper | ->462c10,464156 |
| 004642a0 | `sub_4642A0` | anonymous:no-strings | pure-helper |  |
| 004642e0 | `sub_4642E0` | anonymous:no-strings | pure-helper | ->46431f |
| 00464350 | `sub_464350` | anonymous:no-strings | pure-helper | ->464f60,463e50 |
| 00464500 | `sub_464500` | anonymous:no-strings | pure-helper |  |
| 00464580 | `sub_464580` | anonymous:no-strings | pure-helper | ->4117a0,4117a0 |
| 00464a70 | `sub_464A70` | anonymous:no-strings | pure-helper | ->462510,462510 |
| 00464aa0 | `sub_464AA0` | anonymous:no-strings | pure-helper | ->464b00,412660 |
| 00464bc0 | `sub_464BC0` | anonymous:no-strings | pure-helper | ->465a20,464e50 |
| 00464d50 | `sub_464D50` | anonymous:no-strings | pure-helper | ->463ef0,463ef0 |
| 00464e50 | `sub_464E50` | anonymous:no-strings | pure-helper | ->464eb6,464f12 |
| 00465120 | `sub_465120` | anonymous:no-strings | pure-helper | ->466110,465650 |
| 004653c0 | `sub_4653C0` | anonymous:no-strings | pure-helper | ->465c80,463ef0 |
| 00465620 | `sub_465620` | anonymous:no-strings | pure-helper | ->465f60,462db0 |
| 00465650 | `sub_465650` | anonymous:other-strings | pure-helper | ->4656b5,464e50 |
| 004659f0 | `sub_4659F0` | anonymous:no-strings | pure-helper |  |
| 00465a20 | `sub_465A20` | anonymous:no-strings | pure-helper | ->465a83,465a83 |
| 00465b00 | `sub_465B00` | anonymous:no-strings | pure-helper | ->465a20,462c00 |
| 00465b20 | `sub_465B20` | anonymous:no-strings | pure-helper | ->463ef0,463ef0 |
| 00465c80 | `sub_465C80` | anonymous:no-strings | pure-helper |  |
| 00465cf0 | `sub_465CF0` | anonymous:no-strings | pure-helper | ->465d61,465d9d |
| 00465de0 | `sub_465DE0` | anonymous:no-strings | pure-helper | ->466070,465e27 |
| 00465f60 | `sub_465F60` | anonymous:no-strings | pure-helper | ->465fd0,466010 |
| 00466070 | `sub_466070` | anonymous:no-strings | pure-helper | ->466098,4660cd |
| 00466780 | `sub_466780` | anonymous:no-strings | pure-helper |  |
| 004667d0 | `sub_4667D0` | anonymous:no-strings | pure-helper |  |
| 00466800 | `sub_466800` | anonymous:other-strings | pure-helper |  |
| 004668b0 | `sub_4668B0` | anonymous:no-strings | pure-helper |  |
| 004668e0 | `sub_4668E0` | anonymous:no-strings | pure-helper | ->466910,4669b8 |
| 00466ba0 | `sub_466BA0` | anonymous:no-strings | sync-thread | IAT:LeaveCriticalSection; ->471490,417690 |
| 00466d90 | `sub_466D90` | anonymous:no-strings | pure-helper | ->426e70,4257d0 |
| 00466e20 | `sub_466E20` | anonymous:no-strings | pure-helper | ->426e70,4257d0 |
| 00466ea0 | `sub_466EA0` | product | pure-helper | ->466e20,426000 |
| 004675b0 | `sub_4675B0` | anonymous:other-strings | pure-helper | ->4424e0,413550 |
| 00467800 | `sub_467800` | anonymous:no-strings | pure-helper | ->4424e0,473aa0 |
| 00467d60 | `sub_467D60` | anonymous:no-strings | pure-helper | ->44bd40,44be90 |
| 00467f20 | `sub_467F20` | anonymous:other-strings | pure-helper | ->466d00,413550 |
| 00468530 | `sub_468530` | product | pure-helper | ->471f00,468631 |
| 00469640 | `sub_469640` | product | pure-helper | ->426000,4675b0 |
| 0046a53c | `nullsub_21` | product | pure-helper | ->413550,426000 |
| 0046ccd0 | `sub_46CCD0` | product | pure-helper | ->426d70,425600 |
| 0046fdd0 | `sub_46FDD0` | anonymous:other-strings | pure-helper | ->413550,467de0 |
| 004700a0 | `sub_4700A0` | anonymous:other-strings | pure-helper | ->476ef0,413550 |
| 00470e00 | `sub_470E00` | product | file-io | IAT:DeleteFileA,WriteFile,FlushFileBuffers; ->426000,426000 |
| 00471490 | `sub_471490` | anonymous:no-strings | pure-helper | ->427460,468f40 |
| 00471610 | `sub_471610` | anonymous:no-strings | pure-helper | IAT:GetFileAttributesA,GetLastError; ->427460,4277e0 |
| 004717a0 | `sub_4717A0` | anonymous:other-strings | pure-helper | ->426d70,425600 |
| 00471cb0 | `sub_471CB0` | anonymous:other-strings | pure-helper | ->46fc10,45a370 |
| 00471e30 | `sub_471E30` | anonymous:no-strings | pure-helper | ->448a30,475010 |
| 00471ec0 | `sub_471EC0` | anonymous:no-strings | pure-helper | ->4425b0 |
| 00471f00 | `sub_471F00` | anonymous:no-strings | pure-helper | ->471f00,415240 |
| 00472b60 | `sub_472B60` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00472c20 | `sub_472C20` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00472cd0 | `sub_472CD0` | anonymous:no-strings | pure-helper | ->44e7e0 |
| 00472d60 | `sub_472D60` | anonymous:no-strings | pure-helper | ->473210,474720 |
| 00472e10 | `sub_472E10` | anonymous:no-strings | pure-helper | ->4732d0,4749d0 |
| 00472ec0 | `sub_472EC0` | anonymous:no-strings | pure-helper | ->473390,474c80 |
| 00472f70 | `sub_472F70` | anonymous:no-strings | pure-helper | ->473450,474e90 |
| 00473020 | `sub_473020` | anonymous:no-strings | pure-helper | ->473510,474f10 |
| 004730d0 | `sub_4730D0` | anonymous:no-strings | pure-helper | ->4735d0,474f90 |
| 00473180 | `sub_473180` | anonymous:no-strings | pure-helper | ->44f040,412660 |
| 00473720 | `sub_473720` | anonymous:no-strings | pure-helper |  |
| 00473740 | `sub_473740` | anonymous:no-strings | pure-helper | ->473740,430310 |
| 00473905 | `sub_473905` | anonymous:no-strings | pure-helper | ->430310,473999 |
| 00473a95 | `sub_473A95` | anonymous:no-strings | pure-helper | ->448a30,473c0a |
| 00474720 | `sub_474720` | anonymous:no-strings | pure-helper | ->472c20,474839 |
| 004749d0 | `sub_4749D0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00474c80 | `sub_474C80` | anonymous:no-strings | pure-helper | ->475250,474d96 |
| 00474e90 | `sub_474E90` | anonymous:no-strings | pure-helper | ->4752e0 |
| 00474f10 | `sub_474F10` | anonymous:no-strings | pure-helper | ->452270 |
| 00474f90 | `sub_474F90` | anonymous:no-strings | pure-helper | ->452310,413d50 |
| 004751d0 | `sub_4751D0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00475250 | `sub_475250` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 004752e0 | `sub_4752E0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 004753b0 | `sub_4753B0` | anonymous:no-strings | pure-helper | ->44e8c0 |
| 00475450 | `sub_475450` | anonymous:no-strings | pure-helper | ->44e9a0 |
| 004754e0 | `sub_4754E0` | anonymous:no-strings | pure-helper | ->44ea40 |
| 00475580 | `sub_475580` | anonymous:no-strings | pure-helper | ->475630,4760e0 |
| 004756f0 | `sub_4756F0` | library:stl | library | ->4767b0,47574b |
| 00475920 | `sub_475920` | library:stl | library | ->476800,47597b |
| 00475c91 | `sub_475C91` | anonymous:no-strings | pure-helper |  |
| 00475ca0 | `sub_475CA0` | anonymous:no-strings | pure-helper | ->472b60,413550 |
| 004760e0 | `sub_4760E0` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 004761e0 | `sub_4761E0` | library:stl | library | ->476a00,47623b |
| 00476410 | `sub_476410` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 004764b0 | `sub_4764B0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00476520 | `sub_476520` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 004765b0 | `sub_4765B0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00476660 | `sub_476660` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00476800 | `sub_476800` | anonymous:no-strings | pure-helper | ->41ff60,413420 |
| 00476a00 | `sub_476A00` | anonymous:no-strings | pure-helper | ->476d50,44f040 |
| 00476d50 | `sub_476D50` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00476e40 | `sub_476E40` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00476ef0 | `sub_476EF0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00476fe0 | `sub_476FE0` | anonymous:no-strings | pure-helper | ->413550 |
| 00477080 | `sub_477080` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00477150 | `sub_477150` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00477230 | `sub_477230` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00477340 | `sub_477340` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00477470 | `sub_477470` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00477590 | `sub_477590` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 004776d0 | `sub_4776D0` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00477780 | `sub_477780` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00477830 | `sub_477830` | anonymous:no-strings | pure-helper | ->412930,412930 |
| 00477c00 | `sub_477C00` | anonymous:no-strings | pure-helper | ->477c61,477c61 |
| 00477c80 | `sub_477C80` | anonymous:no-strings | pure-helper | ->468060,467a30 |
| 00477d30 | `sub_477D30` | anonymous:no-strings | pure-helper | ->478280,481180 |
| 0047826e | `sub_47826E` | anonymous:no-strings | pure-helper | ->4782ab,47893f |
| 0047892d | `sub_47892D` | anonymous:no-strings | pure-helper | ->47896a,477c00 |
| 00478c58 | `sub_478C58` | anonymous:no-strings | pure-helper | ->478fd5,468ea0 |
| 00478fc3 | `sub_478FC3` | anonymous:no-strings | pure-helper | ->479000,479394 |
| 0047937f | `sub_47937F` | anonymous:no-strings | pure-helper | ->4793d1,468ea0 |
| 00479638 | `sub_479638` | anonymous:no-strings | pure-helper | ->47968f,412930 |
| 00479a32 | `sub_479A32` | anonymous:no-strings | pure-helper | ->479a8f,481180 |
| 0047a002 | `sub_47A002` | anonymous:no-strings | pure-helper | ->47a048,47a01d |
| 0047a080 | `sub_47A080` | anonymous:no-strings | pure-helper | ->451c50,47a14f |
| 0047a240 | `sub_47A240` | anonymous:no-strings | pure-helper | ->47e960,47a309 |
| 0047a680 | `sub_47A680` | anonymous:no-strings | pure-helper | ->47eba0,47a74f |
| 0047aa10 | `sub_47AA10` | anonymous:no-strings | pure-helper | ->47ea20,47aac4 |
| 0047ae88 | `sub_47AE88` | anonymous:no-strings | pure-helper | ->47aedf,412930 |
| 0047b188 | `sub_47B188` | anonymous:no-strings | pure-helper | ->47b1df,412930 |
| 0047b476 | `sub_47B476` | anonymous:no-strings | pure-helper | ->47b4cd,412930 |
| 0047b7a3 | `sub_47B7A3` | anonymous:no-strings | pure-helper | ->47b7fa,412930 |
| 0047baa5 | `sub_47BAA5` | anonymous:no-strings | pure-helper | ->47bafc,412930 |
| 0047be57 | `sub_47BE57` | anonymous:no-strings | pure-helper | ->47bcc0,412930 |
| 0047c1a7 | `sub_47C1A7` | anonymous:no-strings | pure-helper | ->47c010,412930 |
| 0047c535 | `sub_47C535` | anonymous:no-strings | pure-helper | ->47c35e,412930 |
| 0047c8ac | `sub_47C8AC` | anonymous:no-strings | pure-helper | ->47c6ee,412930 |
| 0047cbef | `sub_47CBEF` | anonymous:no-strings | pure-helper | ->47ca5e,412930 |
| 0047cea7 | `sub_47CEA7` | anonymous:no-strings | pure-helper | ->47cdb6,412930 |
| 0047d167 | `sub_47D167` | anonymous:no-strings | pure-helper | ->47d076,412930 |
| 0047d422 | `sub_47D422` | anonymous:no-strings | pure-helper | ->47d334,412930 |
| 0047d6d5 | `sub_47D6D5` | anonymous:no-strings | pure-helper | ->47d5e4,412930 |
| 0047d992 | `sub_47D992` | anonymous:no-strings | pure-helper | ->47d8a4,412930 |
| 0047dc49 | `sub_47DC49` | anonymous:no-strings | pure-helper | ->47db34,412930 |
| 0047df09 | `sub_47DF09` | anonymous:no-strings | pure-helper | ->47ddf4,412930 |
| 0047e1c3 | `sub_47E1C3` | anonymous:no-strings | pure-helper | ->47e0b1,412930 |
| 0047e486 | `sub_47E486` | anonymous:no-strings | pure-helper | ->47e371,412930 |
| 0047e743 | `sub_47E743` | anonymous:no-strings | pure-helper | ->47e631,47ec40 |
| 0047ef70 | `sub_47EF70` | anonymous:no-strings | pure-helper |  |
| 0047efc0 | `sub_47EFC0` | library:stl | library | ->480250,47f03e |
| 004800a0 | `sub_4800A0` | anonymous:no-strings | pure-helper | ->415240 |
| 00480140 | `sub_480140` | anonymous:other-strings | pure-helper | ->413420,413550 |
| 00480b20 | `sub_480B20` | anonymous:no-strings | pure-helper | ->412930,415240 |
| 00480d30 | `sub_480D30` | anonymous:no-strings | pure-helper |  |
| 00480d90 | `sub_480D90` | anonymous:no-strings | pure-helper | ->480e08,480e08 |
| 00480e40 | `sub_480E40` | library:stl | library | ->412930,481130 |
| 004810a0 | `sub_4810A0` | anonymous:no-strings | pure-helper |  |
| 004810d0 | `sub_4810D0` | anonymous:no-strings | pure-helper |  |
| 00481100 | `sub_481100` | anonymous:no-strings | pure-helper | ->4810a0,4810d0 |
| 004813c7 | `sub_4813C7` | anonymous:other-strings | pure-helper | ->413c90,481180 |
| 00482000 | `sub_482000` | anonymous:no-strings | pure-helper | ->413c90,4820cc |
| 00482100 | `sub_482100` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection; ->467d60,467d60 |
| 004829f0 | `sub_4829F0` | anonymous:no-strings | pure-helper | ->482a30,467800 |
| 00482dc9 | `sub_482DC9` | anonymous:no-strings | pure-helper | ->451b70,451b70 |
| 00482f00 | `sub_482F00` | anonymous:no-strings | pure-helper |  |
| 00482f50 | `sub_482F50` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection; ->467a30,483236 |
| 0048326a | `sub_48326A` | anonymous:no-strings | pure-helper |  |
| 00483270 | `sub_483270` | anonymous:no-strings | pure-helper | ->412930,468ea0 |
| 004833c0 | `sub_4833C0` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection; ->483504,483504 |
| 004837f0 | `sub_4837F0` | anonymous:no-strings | pure-helper | ->4821f0,4821f0 |
| 00483850 | `sub_483850` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00483a10 | `sub_483A10` | product | pure-helper | IAT:GetModuleFileNameA,PathRemoveFileSpecA,PathAppendA; ->413550 |
| 00483b70 | `sub_483B70` | anonymous:other-strings | pure-helper | ->483a10,413550 |
| 00483c80 | `sub_483C80` | anonymous:other-strings | pure-helper | ->41d5d0,41d5d0 |
| 00483d90 | `sub_483D90` | anonymous:no-strings | pure-helper | ->413420,483ec9 |
| 004840c0 | `sub_4840C0` | anonymous:no-strings | pure-helper | ->484240,4841cf |
| 00484240 | `sub_484240` | anonymous:no-strings | pure-helper | ->484400,484400 |
| 00484710 | `sub_484710` | anonymous:no-strings | pure-helper | ->4847c0,484a30 |
| 00484a30 | `sub_484A30` | anonymous:no-strings | pure-helper | ->413420,484e30 |
| 00484e10 | `sub_484E10` | anonymous:no-strings | pure-helper | ->415240 |
| 00484e30 | `sub_484E30` | library:stl | library | ->484e86,484e86 |
| 00485370 | `sub_485370` | anonymous:no-strings | pure-helper | ->485210,473780 |
| 00485470 | `sub_485470` | anonymous:no-strings | pure-helper | ->41f790,485370 |
| 004860b0 | `sub_4860B0` | anonymous:other-strings | pure-helper | ->4113e0,48617e |
| 004868f0 | `sub_4868F0` | anonymous:no-strings | pure-helper |  |
| 00486aa0 | `sub_486AA0` | anonymous:no-strings | pure-helper | ->486310,4861a0 |
| 00486c00 | `sub_486C00` | anonymous:no-strings | pure-helper | ->4868f0,487270 |
| 00486ee0 | `sub_486EE0` | anonymous:no-strings | pure-helper | ->4861a0,413550 |
| 00487270 | `sub_487270` | anonymous:no-strings | pure-helper | ->487270 |
| 00487300 | `sub_487300` | anonymous:no-strings | pure-helper | ->4868f0 |
| 00487330 | `sub_487330` | anonymous:no-strings | pure-helper | ->44f040 |
| 00487360 | `sub_487360` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 004878a0 | `sub_4878A0` | anonymous:no-strings | pure-helper | ->430310,4878e7 |
| 00487900 | `sub_487900` | anonymous:no-strings | pure-helper | ->437780,488030 |
| 00487fd0 | `sub_487FD0` | anonymous:no-strings | pure-helper |  |
| 00488030 | `sub_488030` | library:stl | library | ->488086,488086 |
| 00489770 | `sub_489770` | anonymous:no-strings | pure-helper |  |
| 00489800 | `sub_489800` | anonymous:other-strings | pure-helper | ->415310,48b120 |
| 0048abcc | `nullsub_22` | anonymous:other-strings | pure-helper | ->48abd1,415150 |
| 0048cdc0 | `sub_48CDC0` | anonymous:other-strings | pure-helper | ->413550,48ce69 |
| 0048d6f0 | `sub_48D6F0` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar,GetLastError,WideCharToMultiByte; ->4303d0,48d77f |
| 0048dea0 | `sub_48DEA0` | anonymous:no-strings | sync-thread | IAT:InitializeCriticalSectionEx,GetLastError,SystemTimeToVariantTime; ->48dfb1,413c90 |
| 0048e250 | `sub_48E250` | anonymous:no-strings | pure-helper | IAT:CloseHandle |
| 0048e270 | `sub_48E270` | product | pure-helper | IAT:MultiByteToWideChar,GetEnvironmentStringsW,FreeEnvironmentStringsW; ->413550,420c00 |
| 0048e910 | `sub_48E910` | anonymous:other-strings | file-io|sync-thread | IAT:CreatePipe,SetHandleInformation,InitializeProcThreadAttributeList; ->48f5c0,48e560 |
| 0048f850 | `sub_48F850` | anonymous:other-strings | file-io | IAT:QueryInformationJobObject,Sleep,GetLastError; ->48f8df,413070 |
| 0048fb70 | `sub_48FB70` | anonymous:no-strings | pure-helper | ->41db90,41d9d0 |
| 0048fde0 | `sub_48FDE0` | anonymous:other-strings | pure-helper | ->41f790,48fe5e |
| 0048ff70 | `sub_48FF70` | anonymous:no-strings | pure-helper | ->41f790 |
| 00490010 | `sub_490010` | product | pure-helper | ->41d9d0,41d5f0 |
| 00490150 | `sub_490150` | anonymous:other-strings | pure-helper | ->41f790,4901d1 |
| 004908d0 | `sub_4908D0` | anonymous:other-strings | pure-helper | ->490944,41f0c0 |
| 00490be0 | `sub_490BE0` | anonymous:other-strings | pure-helper | ->490c4f,41f0c0 |
| 00490f70 | `sub_490F70` | anonymous:other-strings | pure-helper | IAT:GetTickCount; ->41f0c0,41f0c0 |
| 004919c0 | `sub_4919C0` | anonymous:other-strings | pure-helper | IAT:GetFileAttributesW,GetTickCount; ->491b0a,491b37 |
| 00493a00 | `sub_493A00` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00493b70 | `sub_493B70` | anonymous:no-strings | pure-helper | ->494060 |
| 00493ba0 | `unknown_libname_88` | anonymous:no-strings | pure-helper |  |
| 00493bd0 | `sub_493BD0` | anonymous:no-strings | pure-helper | ->4556c0,455760 |
| 00493dd0 | `sub_493DD0` | anonymous:no-strings | pure-helper | ->493e70,493ec0 |
| 00494020 | `sub_494020` | anonymous:no-strings | pure-helper | ->4551d0 |
| 00494060 | `sub_494060` | anonymous:no-strings | pure-helper | ->41db90,41db90 |
| 004941e0 | `sub_4941E0` | anonymous:other-strings | pure-helper | ->41f790,494261 |
| 00494400 | `sub_494400` | anonymous:other-strings | pure-helper | ->4941e0,41f790 |
| 00494520 | `sub_494520` | anonymous:other-strings | pure-helper | ->4941e0,41d900 |
| 004945f0 | `sub_4945F0` | anonymous:other-strings | pure-helper | ->4941e0,41d900 |
| 004946b0 | `sub_4946B0` | anonymous:other-strings | pure-helper | ->494400,4942c0 |
| 00495290 | `sub_495290` | anonymous:other-strings | pure-helper | ->494400,4941e0 |
| 004954c0 | `sub_4954C0` | anonymous:other-strings | pure-helper | ->494400,4942c0 |
| 00495720 | `sub_495720` | anonymous:other-strings | pure-helper | ->494400,4941e0 |
| 00495be0 | `sub_495BE0` | anonymous:other-strings | pure-helper | ->494400,494520 |
| 00496140 | `sub_496140` | anonymous:other-strings | pure-helper | ->4946b0,495720 |
| 00496460 | `sub_496460` | anonymous:other-strings | pure-helper | ->494400,4942c0 |
| 00496690 | `sub_496690` | anonymous:other-strings | pure-helper | ->494400,4942c0 |
| 00496bc0 | `sub_496BC0` | anonymous:other-strings | pure-helper | ->494400,4941e0 |
| 00497120 | `sub_497120` | product | pure-helper | ->4941e0,4942c0 |
| 004971b0 | `sub_4971B0` | product | pure-helper | ->494400,4942c0 |
| 004978a0 | `sub_4978A0` | product | pure-helper | ->494400,4945f0 |
| 00498470 | `sub_498470` | product | pure-helper | ->413550,495290 |
| 004989d0 | `sub_4989D0` | anonymous:other-strings | pure-helper | ->498bb2,41f0c0 |
| 00499680 | `sub_499680` | anonymous:other-strings | pure-helper | ->412930,4113e0 |
| 0049b900 | `sub_49B900` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 0049bba0 | `sub_49BBA0` | anonymous:no-strings | pure-helper | ->41db90 |
| 0049bc00 | `sub_49BC00` | anonymous:other-strings | pure-helper | ->412930,412930 |
| 0049c070 | `sub_49C070` | anonymous:other-strings | pure-helper | ->41f790,49c0dd |
| 0049c280 | `sub_49C280` | anonymous:other-strings | pure-helper | ->41f790,49c2ed |
| 0049cab0 | `sub_49CAB0` | product | pure-helper | ->49cb31,41f0c0 |
| 0049cdf0 | `sub_49CDF0` | product | pure-helper | ->41f790,49ce5d |
| 0049d0a0 | `sub_49D0A0` | product | pure-helper | ->41f790,49d10d |
| 0049d8d0 | `sub_49D8D0` | anonymous:other-strings | pure-helper | ->41f790,49d93d |
| 0049e470 | `sub_49E470` | anonymous:no-strings | pure-helper | ->41db90 |
| 0049e4d0 | `sub_49E4D0` | anonymous:no-strings | pure-helper | ->49e510,49e6f0 |
| 0049e510 | `sub_49E510` | product | pure-helper | ->412930,413550 |
| 0049f8dc | `sub_49F8DC` | anonymous:no-strings | pure-helper | ->4174a0 |
| 0049f970 | `sub_49F970` | anonymous:no-strings | pure-helper | IAT:DeleteCriticalSection; ->4a0ba0 |
| 0049fa00 | `sub_49FA00` | anonymous:other-strings | file-io|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,GetCurrentProcess; ->49fd21,49fd21 |
| 004a0880 | `sub_4A0880` | anonymous:no-strings | sync-thread | IAT:WaitForMultipleObjects,EnterCriticalSection,SetEvent; ->4a05e0,4a0ba0 |
| 004a0ba0 | `sub_4A0BA0` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,WaitForMultipleObjects |
| 004a0c80 | `sub_4A0C80` | anonymous:no-strings | pure-helper | ->4a0ce0,4a0d10 |
| 004a0d10 | `sub_4A0D10` | anonymous:no-strings | pure-helper | ->49bba0 |
| 004a0d80 | `sub_4A0D80` | anonymous:no-strings | pure-helper | IAT:DeleteCriticalSection; ->4a0d10,4a0dd0 |
| 004a0dd0 | `sub_4A0DD0` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,CloseHandle; ->4a0e3e,4a0fb3 |
| 004a1420 | `sub_4A1420` | anonymous:no-strings | pure-helper | ->4a1473,4a1492 |
| 004a1991 | `sub_4A1991` | anonymous:no-strings | pure-helper |  |
| 004a19a0 | `sub_4A19A0` | anonymous:no-strings | pure-helper | ->41f0c0,41ee70 |
| 004a1a50 | `sub_4A1A50` | anonymous:no-strings | pure-helper | ->41f0c0,4a1a9a |
| 004a1ce0 | `sub_4A1CE0` | anonymous:other-strings | pure-helper | ->41f790,4a1d74 |
| 004a3690 | `sub_4A3690` | anonymous:other-strings | pure-helper | ->41f790,4a3715 |
| 004a4630 | `sub_4A4630` | anonymous:other-strings | pure-helper | ->413550,4117a0 |
| 004a8490 | `sub_4A8490` | anonymous:no-strings | pure-helper | ->44f040,487270 |
| 004a8d00 | `sub_4A8D00` | anonymous:no-strings | pure-helper | ->437780,413420 |
| 004a9670 | `sub_4A9670` | anonymous:no-strings | pure-helper |  |
| 004a9690 | `sub_4A9690` | anonymous:no-strings | pure-helper |  |
| 004a96b0 | `sub_4A96B0` | anonymous:no-strings | pure-helper |  |
| 004a96d0 | `sub_4A96D0` | anonymous:no-strings | pure-helper | ->44f040 |
| 004a96f0 | `sub_4A96F0` | library:stl | library | ->4a9746,4a9746 |
| 004a9ca0 | `sub_4A9CA0` | anonymous:other-strings | pure-helper | ->4a9d07,4a9d07 |
| 004a9fa0 | `sub_4A9FA0` | product | pure-helper | ->41f790,4aa013 |
| 004aadd0 | `sub_4AADD0` | anonymous:no-strings | pure-helper | ->413070 |
| 004ab240 | `sub_4AB240` | anonymous:no-strings | pure-helper |  |
| 004ab2e0 | `sub_4AB2E0` | anonymous:other-strings | file-io|sync-thread | IAT:GetTempPathA,CreateDirectoryA,GetLastError; ->4ab680,4ab654 |
| 004ad4c0 | `sub_4AD4C0` | anonymous:no-strings | pure-helper | ->430570 |
| 004ad810 | `sub_4AD810` | anonymous:no-strings | pure-helper |  |
| 004ad820 | `sub_4AD820` | anonymous:no-strings | sync-thread | IAT:SetEvent,WaitForSingleObject,CloseHandle; ->4ad860,411350 |
| 004ad9e0 | `sub_4AD9E0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->4ada95,56d1e0 |
| 004adc50 | `sub_4ADC50` | product | ui-window|sync-thread | IAT:SendMessageA,GetKeyState,GetFocus; ->4adf24,412da0 |
| 004ae5e0 | `sub_4AE5E0` | anonymous:other-strings | ui-window|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,GetWindowRect; ->412930,4ae8aa |
| 004af1f0 | `sub_4AF1F0` | product | sync-thread | IAT:SetEvent,EnterCriticalSection,LeaveCriticalSection; ->4136e0,4136e0 |
| 004af8e0 | `sub_4AF8E0` | anonymous:no-strings | sync-thread | IAT:SetEvent; ->4aeb60 |
| 004af930 | `sub_4AF930` | anonymous:no-strings | ui-window|sync-thread | IAT:SetEvent,KillTimer; ->4aeb60 |
| 004af9c0 | `sub_4AF9C0` | anonymous:no-strings | pure-helper | ->4ae9d0 |
| 004af9d0 | `sub_4AF9D0` | anonymous:no-strings | pure-helper | ->4afa70,4afac9 |
| 004afbf7 | `sub_4AFBF7` | anonymous:no-strings | pure-helper | ->4ad820 |
| 004afc10 | `sub_4AFC10` | anonymous:no-strings | pure-helper |  |
| 004afc20 | `?EndModalState@CWnd@@UAEXXZ` | library:mfc | library | IAT:EnableWindow |
| 004afc30 | `?BeginModalState@CWnd@@UAEXXZ` | library:mfc | library | IAT:EnableWindow |
| 004afc60 | `sub_4AFC60` | anonymous:no-strings | pure-helper | ->4afc98,4139f0 |
| 004afdc0 | `sub_4AFDC0` | anonymous:no-strings | pure-helper | ->413c90,4b0360 |
| 004aff20 | `unknown_libname_90` | anonymous:no-strings | pure-helper | ->413c90,413c20 |
| 004affde | `sub_4AFFDE` | anonymous:no-strings | pure-helper | ->413c90,413c20 |
| 004b0052 | `sub_4B0052` | anonymous:no-strings | pure-helper | ->413c30,413c90 |
| 004b0090 | `sub_4B0090` | anonymous:no-strings | pure-helper | ->4139f0,413b80 |
| 004b0110 | `sub_4B0110` | anonymous:no-strings | pure-helper | ->4b01a1,4b0090 |
| 004b0250 | `sub_4B0250` | anonymous:no-strings | pure-helper | ->413b80,413c90 |
| 004b02d0 | `sub_4B02D0` | anonymous:no-strings | pure-helper | ->4b0360,4b0250 |
| 004b0360 | `sub_4B0360` | anonymous:no-strings | pure-helper | ->413b80,4139a0 |
| 004b0460 | `sub_4B0460` | anonymous:no-strings | pure-helper | ->413c90 |
| 004b0540 | `sub_4B0540` | anonymous:no-strings | pure-helper |  |
| 004b0580 | `sub_4B0580` | anonymous:no-strings | pure-helper |  |
| 004b0680 | `sub_4B0680` | anonymous:other-strings | pure-helper | IAT:DeleteCriticalSection; ->4a0dd0,4a0ba0 |
| 004b07c0 | `sub_4B07C0` | product | pure-helper |  |
| 004b07e0 | `sub_4B07E0` | product | pure-helper | ->4b5b00,4b5d30 |
| 004b0880 | `sub_4B0880` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection; ->4a0930,4a0dd0 |
| 004b29c0 | `sub_4B29C0` | anonymous:no-strings | pure-helper | ->4b29e0 |
| 004b2a43 | `sub_4B2A43` | anonymous:no-strings | pure-helper | ->4b0680 |
| 004b2a50 | `sub_4B2A50` | anonymous:no-strings | pure-helper |  |
| 004b2a60 | `sub_4B2A60` | anonymous:no-strings | pure-helper |  |
| 004b2a70 | `sub_4B2A70` | anonymous:no-strings | pure-helper | ->411350 |
| 004b2c60 | `sub_4B2C60` | anonymous:no-strings | gdi-draw | IAT:CreateCompatibleDC,LPtoDP,CreateCompatibleBitmap; ->4b2d8c |
| 004b2dc0 | `sub_4B2DC0` | anonymous:no-strings | gdi-draw | IAT:BitBlt; ->4b2e4b,4b2e4b |
| 004b2e80 | `sub_4B2E80` | product | pure-helper | ->4b2dc0,411350 |
| 004b3040 | `sub_4B3040` | anonymous:no-strings | pure-helper | ->56cd30,412da0 |
| 004b3260 | `sub_4B3260` | anonymous:no-strings | pure-helper | ->4b32a0,411350 |
| 004b3400 | `sub_4B3400` | anonymous:no-strings | pure-helper |  |
| 004b3460 | `sub_4B3460` | anonymous:other-strings | ui-window | IAT:GetWindowRect,CreateRoundRectRgn,SetWindowRgn; ->412da0,459fe0 |
| 004b3800 | `sub_4B3800` | anonymous:no-strings | ui-window | IAT:InvalidateRect; ->56d1e0 |
| 004b3820 | `sub_4B3820` | anonymous:no-strings | ui-window | IAT:GetClientRect,CopyRect,RoundRect; ->4b4090,4b38cf |
| 004b4014 | `sub_4B4014` | anonymous:no-strings | ui-window | IAT:GetTickCount,SetTimer; ->4bfc90,413c90 |
| 004b41b0 | `j_?OnCancel@CDialog@@MAEXXZ` | named-other | pure-helper |  |
| 004b41c0 | `sub_4B41C0` | anonymous:no-strings | pure-helper | ->4bffb0,4b4240 |
| 004b4240 | `sub_4B4240` | anonymous:other-strings | ui-window|sync-thread | IAT:KillTimer,SetTimer,CreateThread; ->4b50d0,42b260 |
| 004b4c40 | `sub_4B4C40` | anonymous:no-strings | pure-helper | ->4b2c60,4b3970 |
| 004b4cd0 | `sub_4B4CD0` | anonymous:no-strings | pure-helper |  |
| 004b4ce0 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z` | library:cpp-other | library | IAT:GetWindowRect; ->4b38b0,4b4dc0 |
| 004b4fa0 | `sub_4B4FA0` | anonymous:no-strings | pure-helper | ->4139f0,4b5500 |
| 004b52a0 | `sub_4B52A0` | anonymous:no-strings | pure-helper | ->4b52a0 |
| 004b52d9 | `sub_4B52D9` | anonymous:no-strings | pure-helper | ->4b3260 |
| 004b52f0 | `?Escape@CDC@@UAEHHHPBDPAX@Z` | library:mfc | library | IAT:Escape |
| 004b5310 | `?GrayStringA@CDC@@UAEHPAVCBrush@@P6GHPAUHDC__@@JH@ZJHHHHH@Z` | library:mfc | library | IAT:GrayStringA |
| 004b5340 | `?DrawTextExA@CDC@@UAEHPADHPAUtagRECT@@IPAUtagDRAWTEXTPARAMS@@@Z` | library:mfc | library | IAT:DrawTextExA |
| 004b5360 | `?TabbedTextOutA@CDC@@UAE?AVCSize@@HHPBDHHPAHH@Z` | library:mfc | library | IAT:TabbedTextOutA |
| 004b53a0 | `?ExtTextOutA@CDC@@UAEHHHIPBUtagRECT@@PBDIPAH@Z` | library:mfc | library | IAT:ExtTextOutA |
| 004b53d0 | `?TextOutA@CDC@@UAEHHHPBDH@Z` | library:mfc | library | IAT:TextOutA |
| 004b53f0 | `?RectVisible@CDC@@UBEHPBUtagRECT@@@Z` | library:mfc | library | IAT:RectVisible |
| 004b5410 | `unknown_libname_92` | anonymous:no-strings | pure-helper | IAT:PtVisible |
| 004b5430 | `sub_4B5430` | anonymous:no-strings | pure-helper | ->413af0,413af0 |
| 004b5500 | `sub_4B5500` | anonymous:no-strings | pure-helper | ->413af0,413af0 |
| 004b55b0 | `sub_4B55B0` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 004b5600 | `sub_4B5600` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 004b5650 | `?DrawTextA@CDC@@UAEHPBDHPAUtagRECT@@I@Z` | library:mfc | library | IAT:DrawTextA |
| 004b56a0 | `sub_4B56A0` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 004b56f0 | `sub_4B56F0` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 004b5730 | `sub_4B5730` | anonymous:no-strings | pure-helper | ->411350,4b5809 |
| 004b5840 | `sub_4B5840` | anonymous:no-strings | pure-helper | ->4139f0,413af0 |
| 004b58e0 | `sub_4B58E0` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 004b5920 | `sub_4B5920` | library:stl | library | ->4b0460,4afff0 |
| 004b5a40 | `sub_4B5A40` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 004b5b00 | `sub_4B5B00` | anonymous:no-strings | pure-helper |  |
| 004b5b90 | `sub_4B5B90` | product | pure-helper | ->4b5bc8,4b5bc8 |
| 004b5cc0 | `sub_4B5CC0` | product | pure-helper | ->4b5d30 |
| 004b5d00 | `sub_4B5D00` | product | pure-helper | ->4b63d0,45b090 |
| 004b69a0 | `sub_4B69A0` | anonymous:no-strings | pure-helper |  |
| 004b69c0 | `sub_4B69C0` | anonymous:no-strings | pure-helper | ->4b6a00,411350 |
| 004b6a00 | `sub_4B6A00` | anonymous:other-strings | pure-helper | ->4b5920 |
| 004b6ab0 | `sub_4B6AB0` | anonymous:no-strings | pure-helper |  |
| 004b6af0 | `sub_4B6AF0` | anonymous:no-strings | pure-helper |  |
| 004b6b00 | `sub_4B6B00` | anonymous:no-strings | pure-helper |  |
| 004b6b20 | `sub_4B6B20` | anonymous:no-strings | ui-window | IAT:IsWindow; ->4b6b35,56d1e0 |
| 004b6b90 | `sub_4B6B90` | anonymous:other-strings | pure-helper | ->56cd30 |
| 004b6d60 | `sub_4B6D60` | anonymous:no-strings | pure-helper |  |
| 004b6d70 | `sub_4B6D70` | anonymous:other-strings | pure-helper | ->4e4870,411350 |
| 004b6df0 | `sub_4B6DF0` | anonymous:no-strings | pure-helper |  |
| 004b6e00 | `j_?Default@CWnd@@IAEJXZ` | named-other | ui-window | IAT:LoadCursorA,SetWindowLongA,GetWindowRect; ->412e80,4b6eb6 |
| 004b82c0 | `sub_4B82C0` | anonymous:no-strings | pure-helper | ->4b82fe,4b832b |
| 004b8370 | `sub_4B8370` | anonymous:other-strings | pure-helper | ->4b83ad,4b83e0 |
| 004b8810 | `sub_4B8810` | library:json | library | IAT:SendMessageA; ->565100,565140 |
| 004b8b50 | `sub_4B8B50` | anonymous:no-strings | pure-helper | ->4b8b88,4b8bbb |
| 004b8cd0 | `sub_4B8CD0` | anonymous:no-strings | pure-helper | ->4b8d0c,4b8d40 |
| 004b8e90 | `sub_4B8E90` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->4b8ef0,4139f0 |
| 004b8fd0 | `sub_4B8FD0` | anonymous:other-strings | pure-helper | ->4b901a,4b9065 |
| 004b9130 | `sub_4B9130` | anonymous:no-strings | ui-window | IAT:GetSystemMetrics,GetClientRect; ->4b9239,4b9225 |
| 004b9280 | `sub_4B9280` | anonymous:no-strings | ui-window | IAT:LoadAcceleratorsA,TranslateAcceleratorA,LoadMenuW; ->564f80,4b946f |
| 004b9620 | `sub_4B9620` | anonymous:no-strings | ui-window | IAT:IsWindow; ->4b9635,4b9620 |
| 004b978c | `nullsub_27` | anonymous:other-strings | ui-window | IAT:SendMessageA,GetParent; ->413c90,4b990d |
| 004b9f00 | `sub_4B9F00` | anonymous:other-strings | pure-helper | IAT:GetWindowLongA; ->4afff0,413c90 |
| 004b9fa0 | `sub_4B9FA0` | anonymous:no-strings | ui-window | IAT:SendMessageA,IsWindowVisible; ->4b9ff6,4ba066 |
| 004ba1b0 | `?Scroll@XOleIPSite@COleControlSite@@UAGJUtagSIZE@@@Z` | library:mfc | library |  |
| 004ba1e0 | `?AfxGetMainWnd@@YGPAVCWnd@@XZ` | library:cpp-other | library |  |
| 004ba200 | `unknown_libname_94` | anonymous:no-strings | pure-helper | IAT:LoadMenuW |
| 004ba270 | `sub_4BA270` | anonymous:no-strings | pure-helper | ->411350 |
| 004ba2f0 | `?MoveWindow@CWnd@@QAEXPBUtagRECT@@H@Z` | library:mfc | library |  |
| 004ba320 | `sub_4BA320` | anonymous:no-strings | pure-helper |  |
| 004ba330 | `sub_4BA330` | anonymous:no-strings | pure-helper | ->4b5920,4ba3b2 |
| 004ba3d0 | `sub_4BA3D0` | anonymous:no-strings | pure-helper | ->4b5920 |
| 004ba4c4 | `nullsub_28` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA; ->4ba4fc,4ba565 |
| 004ba6c0 | `sub_4BA6C0` | anonymous:no-strings | pure-helper |  |
| 004ba6d0 | `sub_4BA6D0` | anonymous:other-strings | ui-window | IAT:IsWindow,CreateSolidBrush; ->41d5d0,4ba7dc |
| 004ba940 | `sub_4BA940` | anonymous:no-strings | pure-helper | IAT:GetTextExtentPoint32A |
| 004ba980 | `?GetFont@CWnd@@QBEPAVCFont@@XZ` | library:mfc | library | IAT:SendMessageA |
| 004ba9a0 | `sub_4BA9A0` | anonymous:no-strings | pure-helper |  |
| 004ba9d0 | `sub_4BA9D0` | anonymous:no-strings | pure-helper |  |
| 004baa50 | `sub_4BAA50` | anonymous:no-strings | pure-helper | ->411350 |
| 004baa90 | `sub_4BAA90` | anonymous:no-strings | pure-helper |  |
| 004baaa0 | `sub_4BAAA0` | anonymous:no-strings | pure-helper |  |
| 004baab0 | `sub_4BAAB0` | anonymous:no-strings | pure-helper | ->4bab20,411350 |
| 004baaf0 | `??1CDialogEx@@UAE@XZ` | library:cpp-other | library | ->4b5920,4b5920 |
| 004babc0 | `sub_4BABC0` | anonymous:no-strings | pure-helper |  |
| 004bac00 | `sub_4BAC00` | anonymous:other-strings | pure-helper | ->413c90,4bad39 |
| 004bad38 | `nullsub_29` | anonymous:no-strings | pure-helper | ->413740,413c90 |
| 004bad70 | `sub_4BAD70` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004badb0 | `sub_4BADB0` | anonymous:no-strings | pure-helper | ->4b0360 |
| 004bade0 | `sub_4BADE0` | anonymous:other-strings | pure-helper | ->412da0,4bae7e |
| 004bb330 | `sub_4BB330` | anonymous:no-strings | pure-helper | ->4bced0,411350 |
| 004bb380 | `sub_4BB380` | anonymous:no-strings | pure-helper | ->4d3a30,413c90 |
| 004bb500 | `sub_4BB500` | anonymous:no-strings | pure-helper |  |
| 004bb510 | `sub_4BB510` | anonymous:no-strings | pure-helper | IAT:SetWindowLongA; ->4d3b70,4bb601 |
| 004bb790 | `sub_4BB790` | anonymous:other-strings | pure-helper | IAT:EnableScrollBar; ->4bb7f8,4bb8b4 |
| 004bba20 | `sub_4BBA20` | anonymous:no-strings | pure-helper | ->4bcbf0 |
| 004bba30 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z_0` | library:cpp-other | library | ->4bcbf0 |
| 004bba50 | `sub_4BBA50` | anonymous:no-strings | pure-helper | ->4bcf60,4bba9d |
| 004bbc00 | `sub_4BBC00` | anonymous:no-strings | pure-helper | ->4bcf60,4bbc49 |
| 004bbd40 | `sub_4BBD40` | anonymous:other-strings | ui-window | IAT:IsWindow; ->4bcf60,4bbd8f |
| 004bc640 | `sub_4BC640` | anonymous:no-strings | ui-window | IAT:CreatePopupMenu,AppendMenuA,EnableMenuItem; ->4136e0,4f0a90 |
| 004bccc0 | `sub_4BCCC0` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,SetRectEmpty; ->4bce85,4bce1a |
| 004bcf60 | `sub_4BCF60` | anonymous:other-strings | pure-helper | IAT:HeapCreate,GetModuleHandleA,GetProcAddress; ->4bcfd4 |
| 004bd170 | `sub_4BD170` | anonymous:no-strings | pure-helper |  |
| 004bd180 | `unknown_libname_95` | anonymous:no-strings | pure-helper |  |
| 004bd190 | `sub_4BD190` | anonymous:no-strings | pure-helper |  |
| 004bd1a0 | `sub_4BD1A0` | anonymous:no-strings | pure-helper |  |
| 004bd1b0 | `sub_4BD1B0` | anonymous:no-strings | pure-helper |  |
| 004bd1d0 | `sub_4BD1D0` | anonymous:no-strings | pure-helper |  |
| 004bd1e0 | `sub_4BD1E0` | anonymous:no-strings | pure-helper |  |
| 004bd200 | `sub_4BD200` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004bd240 | `?SetFadeInactiveImage@CMFCVisualManager@@QAEXH@Z` | library:mfc | library |  |
| 004bd250 | `sub_4BD250` | anonymous:no-strings | pure-helper |  |
| 004bd260 | `sub_4BD260` | anonymous:no-strings | pure-helper |  |
| 004bd270 | `sub_4BD270` | anonymous:no-strings | pure-helper |  |
| 004bd280 | `sub_4BD280` | anonymous:no-strings | pure-helper |  |
| 004bd2a0 | `sub_4BD2A0` | anonymous:no-strings | pure-helper |  |
| 004bd2b0 | `sub_4BD2B0` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004bd2f0 | `sub_4BD2F0` | anonymous:no-strings | pure-helper | ->4b0360 |
| 004bd310 | `sub_4BD310` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004bd350 | `sub_4BD350` | anonymous:no-strings | pure-helper | ->4b0360 |
| 004bd370 | `sub_4BD370` | anonymous:no-strings | pure-helper |  |
| 004bd380 | `sub_4BD380` | anonymous:no-strings | pure-helper | ->4bd3a4,4b0360 |
| 004bd3e0 | `sub_4BD3E0` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 004bd420 | `sub_4BD420` | anonymous:no-strings | pure-helper |  |
| 004bd430 | `sub_4BD430` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004bd470 | `sub_4BD470` | anonymous:no-strings | pure-helper | ->4b0090,413c90 |
| 004bd520 | `sub_4BD520` | anonymous:no-strings | pure-helper | ->56cd30,413c90 |
| 004bd8a0 | `sub_4BD8A0` | anonymous:no-strings | pure-helper | ->4bd8e0,411350 |
| 004bdb60 | `sub_4BDB60` | anonymous:no-strings | pure-helper |  |
| 004bdbc0 | `sub_4BDBC0` | product | ui-window | IAT:GetClientRect,SystemParametersInfoA,GetWindowRect; ->4be540,4be140 |
| 004bdf60 | `sub_4BDF60` | anonymous:no-strings | ui-window | IAT:InvalidateRect; ->56d1e0,4be540 |
| 004bdf80 | `sub_4BDF80` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,InvalidateRect; ->4bf840,4136e0 |
| 004be140 | `sub_4BE140` | anonymous:no-strings | pure-helper | ->4136e0,4136e0 |
| 004be3e0 | `sub_4BE3E0` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,GetClientRect; ->4be3f5,4be44f |
| 004be540 | `sub_4BE540` | anonymous:other-strings | pure-helper | ->4be5c0,564540 |
| 004be5c0 | `sub_4BE5C0` | anonymous:other-strings | gdi-draw | IAT:GetTextExtentPoint32A,RoundRect,GetObjectA; ->4b0360,4be6b7 |
| 004bebf0 | `sub_4BEBF0` | anonymous:other-strings | ui-window|gdi-draw | IAT:TextOutW,GetClientRect,GetTextExtentPoint32A; ->4bebf0,4bea50 |
| 004bf840 | `sub_4BF840` | anonymous:no-strings | ui-window | IAT:InvalidateRect; ->4136e0,4be010 |
| 004bf910 | `sub_4BF910` | anonymous:no-strings | pure-helper |  |
| 004bf920 | `sub_4BF920` | anonymous:no-strings | pure-helper | ->4b2c60,4bf300 |
| 004bf9b0 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z_1` | library:cpp-other | library | ->4be430 |
| 004bf9ee | `sub_4BF9EE` | anonymous:no-strings | pure-helper | ->4bd8a0,4b0360 |
| 004bfad0 | `sub_4BFAD0` | anonymous:no-strings | pure-helper | IAT:?DestroyFrames@CxImage@@QAE_NXZ,?Destroy@CxImage@@QAE_NXZ |
| 004bfb90 | `sub_4BFB90` | anonymous:no-strings | pure-helper | ->56cd30,413c90 |
| 004bfc50 | `sub_4BFC50` | anonymous:no-strings | pure-helper | ->4bfc90,411350 |
| 004bfd70 | `sub_4BFD70` | anonymous:no-strings | pure-helper |  |
| 004bfdd0 | `sub_4BFDD0` | anonymous:no-strings | pure-helper |  |
| 004bfde0 | `sub_4BFDE0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->56d1e0 |
| 004bfe10 | `sub_4BFE10` | anonymous:no-strings | pure-helper | IAT:GetSysColor |
| 004bfe20 | `sub_4BFE20` | anonymous:no-strings | pure-helper | IAT:GetSysColor; ->4bfc50 |
| 004bfe40 | `nullsub_30` | anonymous:no-strings | pure-helper |  |
| 004bfe50 | `nullsub_2` | anonymous:no-strings | pure-helper |  |
| 004bfe60 | `sub_4BFE60` | anonymous:no-strings | pure-helper |  |
| 004bfe90 | `sub_4BFE90` | anonymous:other-strings | pure-helper | ->412350,413420 |
| 004bffb0 | `sub_4BFFB0` | anonymous:no-strings | pure-helper | IAT:LoadIconW; ->56cd30,45d4e0 |
| 004c0100 | `sub_4C0100` | anonymous:no-strings | pure-helper | ->4b4240,411350 |
| 004c0140 | `sub_4C0140` | anonymous:no-strings | pure-helper |  |
| 004c0190 | `sub_4C0190` | anonymous:no-strings | ui-window|sync-thread | IAT:GetSystemMenu,EnterCriticalSection,LeaveCriticalSection; ->412da0,471cb0 |
| 004c06a0 | `sub_4C06A0` | product | pure-helper | IAT:DestroyWindow; ->45d630,45edb0 |
| 004c0930 | `nullsub_5` | anonymous:no-strings | pure-helper |  |
| 004c0940 | `nullsub_31` | anonymous:no-strings | pure-helper | ->5711e0,4c0a0f |
| 004c0d30 | `sub_4C0D30` | anonymous:no-strings | pure-helper | ->4c12e0,40c490 |
| 004c0ef0 | `sub_4C0EF0` | anonymous:no-strings | pure-helper | ->4c12e0,40c490 |
| 004c0f50 | `sub_4C0F50` | anonymous:no-strings | pure-helper | ->4c12e0,40d700 |
| 004c10e0 | `sub_4C10E0` | anonymous:no-strings | pure-helper | ->4c12e0,4c1270 |
| 004c11a0 | `sub_4C11A0` | anonymous:no-strings | pure-helper | ->4c12e0,4c1270 |
| 004c1270 | `sub_4C1270` | anonymous:no-strings | pure-helper | ->5722d0 |
| 004c12e0 | `sub_4C12E0` | anonymous:no-strings | pure-helper | ->4c1306,4afff0 |
| 004c14e2 | `sub_4C14E2` | anonymous:no-strings | pure-helper | ->413c90,5713f0 |
| 004c15c0 | `sub_4C15C0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->56d1e0 |
| 004c15f0 | `sub_4C15F0` | anonymous:no-strings | pure-helper | ->4c1614,4c1665 |
| 004c16b0 | `sub_4C16B0` | anonymous:no-strings | pure-helper |  |
| 004c16d0 | `sub_4C16D0` | anonymous:no-strings | pure-helper | ->4c1980,4c19c0 |
| 004c1980 | `sub_4C1980` | anonymous:no-strings | pure-helper |  |
| 004c19a0 | `sub_4C19A0` | anonymous:no-strings | pure-helper |  |
| 004c19c0 | `sub_4C19C0` | library:stl | library | ->4c1a16,4c1a16 |
| 004c1d51 | `sub_4C1D51` | anonymous:no-strings | pure-helper | ->4c0100 |
| 004c1d60 | `sub_4C1D60` | library:stl | library | ->4b0460,4afff0 |
| 004c1e80 | `sub_4C1E80` | anonymous:no-strings | pure-helper |  |
| 004c1f30 | `sub_4C1F30` | anonymous:other-strings | ui-window|gdi-draw | IAT:GetParent,SendMessageA,FillRect; ->4c1e80,4c1e80 |
| 004c2490 | `sub_4C2490` | anonymous:no-strings | pure-helper |  |
| 004c24a0 | `sub_4C24A0` | anonymous:other-strings | ui-window|gdi-draw | IAT:SendMessageA,CopyRect,GetObjectA; ->4b5920,411350 |
| 004c2f00 | `sub_4C2F00` | anonymous:no-strings | pure-helper | ->411350 |
| 004c2f50 | `sub_4C2F50` | anonymous:no-strings | pure-helper | ->56cd30,4d3a30 |
| 004c3180 | `sub_4C3180` | anonymous:no-strings | pure-helper | ->4c31d0,411350 |
| 004c31c0 | `sub_4C31C0` | anonymous:no-strings | pure-helper | ->4b5920,42b260 |
| 004c3430 | `sub_4C3430` | anonymous:no-strings | pure-helper |  |
| 004c3470 | `sub_4C3470` | anonymous:no-strings | pure-helper |  |
| 004c3480 | `sub_4C3480` | anonymous:no-strings | ui-window | IAT:ShowScrollBar,InvalidateRect,IsWindow; ->569ca0,4c6250 |
| 004c3fc0 | `sub_4C3FC0` | anonymous:no-strings | pure-helper | ->413c90,413c90 |
| 004c40b0 | `sub_4C40B0` | anonymous:no-strings | pure-helper | ->4c6d80,4b0360 |
| 004c4340 | `sub_4C4340` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 004c4430 | `sub_4C4430` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,InvalidateRect; ->4c7760,42b260 |
| 004c4af0 | `sub_4C4AF0` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,GetTextMetricsA; ->411350,413c90 |
| 004c4fa0 | `sub_4C4FA0` | anonymous:other-strings | ui-window|gdi-draw | IAT:GetObjectA,CreateFontIndirectA,SendMessageA; ->4c5031,4c6b10 |
| 004c54fa | `sub_4C54FA` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->413c90,4b5040 |
| 004c5b30 | `sub_4C5B30` | product | ui-window|sync-thread | IAT:IsWindow,PostMessageA,SendMessageA; ->4c5b3e,4c6b60 |
| 004c64e0 | `sub_4C64E0` | anonymous:other-strings | ui-window | IAT:IsWindow,SendMessageA; ->4c5b30,4c5b90 |
| 004c6b10 | `sub_4C6B10` | anonymous:no-strings | pure-helper | ->4c6b34,4c6ba1 |
| 004c6c40 | `sub_4C6C40` | anonymous:no-strings | pure-helper | ->4c6c65,4c88b0 |
| 004c6cb0 | `sub_4C6CB0` | anonymous:no-strings | pure-helper | ->42b260 |
| 004c6ce0 | `sub_4C6CE0` | anonymous:no-strings | pure-helper | ->4c7760 |
| 004c6d00 | `sub_4C6D00` | anonymous:no-strings | pure-helper | ->4c77a0 |
| 004c6d60 | `sub_4C6D60` | anonymous:no-strings | pure-helper | ->4c77a0,4c6dd1 |
| 004c6ff0 | `sub_4C6FF0` | anonymous:no-strings | pure-helper |  |
| 004c7030 | `sub_4C7030` | anonymous:no-strings | pure-helper |  |
| 004c7070 | `sub_4C7070` | anonymous:no-strings | pure-helper | ->4c77a0 |
| 004c70e0 | `sub_4C70E0` | anonymous:no-strings | pure-helper | ->4c70e0,4c71e6 |
| 004c78c0 | `sub_4C78C0` | anonymous:no-strings | pure-helper | ->4b0360,4c7760 |
| 004c7960 | `sub_4C7960` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 004c7ea0 | `sub_4C7EA0` | anonymous:no-strings | pure-helper | ->4c77a0,4c8bc0 |
| 004c88b0 | `sub_4C88B0` | anonymous:no-strings | pure-helper | ->437780,4c8e30 |
| 004c8b60 | `sub_4C8B60` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 004c8e30 | `sub_4C8E30` | library:stl | library | ->4c8e86,4c8e86 |
| 004c91d0 | `sub_4C91D0` | anonymous:no-strings | pure-helper |  |
| 004c91e0 | `sub_4C91E0` | anonymous:no-strings | pure-helper | IAT:GetCapture |
| 004c9210 | `sub_4C9210` | anonymous:no-strings | pure-helper |  |
| 004c9220 | `sub_4C9220` | anonymous:no-strings | pure-helper | ->411350 |
| 004c9260 | `sub_4C9260` | anonymous:no-strings | pure-helper | ->4139f0,413af0 |
| 004c9740 | `sub_4C9740` | anonymous:no-strings | pure-helper |  |
| 004c9840 | `sub_4C9840` | anonymous:no-strings | pure-helper | ->4c9880,411350 |
| 004c9880 | `sub_4C9880` | anonymous:no-strings | pure-helper |  |
| 004c9930 | `sub_4C9930` | anonymous:other-strings | ui-window | IAT:?IsValid@CxImage@@QBE_NXZ,?Destroy@CxImage@@QAE_NXZ,FindResourceA; ->4c99df,4c9a1e |
| 004c9b40 | `sub_4C9B40` | anonymous:other-strings | ui-window | IAT:IsWindow,InvalidateRect,GetClientRect; ->4c9930,4c9930 |
| 004ca0f0 | `sub_4CA0F0` | anonymous:no-strings | ui-window | IAT:GetCursorPos,ScreenToClient,LoadCursorA; ->4c9a80,4ca39f |
| 004ca3e0 | `sub_4CA3E0` | anonymous:no-strings | pure-helper | ->4ca420,411350 |
| 004ca420 | `sub_4CA420` | anonymous:no-strings | pure-helper | ->4c31d0,4d3b70 |
| 004ca6d0 | `sub_4CA6D0` | anonymous:no-strings | ui-window | IAT:IsWindow,GetWindowRect; ->4ca76c,4c7cc0 |
| 004ca840 | `sub_4CA840` | anonymous:no-strings | pure-helper |  |
| 004ca8c0 | `sub_4CA8C0` | anonymous:no-strings | ui-window | IAT:?Destroy@CxImage@@QAE_NXZ,SendMessageA,IsWindow; ->4ca520,4cb1b0 |
| 004cafe0 | `sub_4CAFE0` | anonymous:no-strings | ui-window | IAT:IsWindow,InflateRect,IsWindowVisible; ->4ca520,4cb940 |
| 004cb6b0 | `sub_4CB6B0` | anonymous:other-strings | pure-helper | ->4afff0,4afc60 |
| 004cb760 | `sub_4CB760` | product | ui-window | IAT:IsWindow,SendMessageA,OffsetRect; ->4cb7d5,4ba940 |
| 004cbdff | `sub_4CBDFF` | anonymous:no-strings | ui-window|sync-thread | IAT:IsWindow,GetWindowRect,EnterCriticalSection; ->413c90,4c6d00 |
| 004cc32c | `nullsub_32` | anonymous:no-strings | ui-window | IAT:IsWindow,InvalidateRect; ->4cc2c7,413c90 |
| 004cc5d0 | `sub_4CC5D0` | anonymous:no-strings | ui-window | IAT:LoadMenuW,GetSubMenu,SendMessageA; ->4cc659,4cc6d8 |
| 004cc6f0 | `sub_4CC6F0` | anonymous:other-strings | pure-helper | IAT:GetSysColor |
| 004cc710 | `sub_4CC710` | anonymous:other-strings | pure-helper | IAT:GetSysColor |
| 004cc730 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z_2` | library:cpp-other | library | IAT:PostMessageA,IsWindow; ->4cb240,4cc7be |
| 004cc930 | `sub_4CC930` | product | pure-helper | ->4db850,4c6b10 |
| 004cd045 | `sub_4CD045` | anonymous:no-strings | ui-window|sync-thread | IAT:IsWindow,GetClientRect,EnterCriticalSection; ->413c90,4cd08d |
| 004cd578 | `sub_4CD578` | anonymous:no-strings | pure-helper | ->4ca3e0 |
| 004cd590 | `sub_4CD590` | anonymous:other-strings | pure-helper | IAT:PtInRect,MessageBoxA; ->412da0,567c70 |
| 004cd770 | `sub_4CD770` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 004cd7c0 | `sub_4CD7C0` | anonymous:no-strings | pure-helper |  |
| 004cd7d0 | `sub_4CD7D0` | anonymous:no-strings | pure-helper |  |
| 004cd7e0 | `sub_4CD7E0` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 004cd810 | `sub_4CD810` | anonymous:no-strings | pure-helper | ->468ea0,4cd8c6 |
| 004cda10 | `sub_4CDA10` | product | pure-helper | ->412da0,413740 |
| 004cdab0 | `sub_4CDAB0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->4cdac4 |
| 004cdae0 | `sub_4CDAE0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->413420,4cdb65 |
| 004cdbe0 | `sub_4CDBE0` | anonymous:no-strings | pure-helper | ->4cdea0,412da0 |
| 004cde87 | `sub_4CDE87` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection; ->413c90,4ce0c7 |
| 004ce4ef | `sub_4CE4EF` | anonymous:no-strings | pure-helper | ->4cd770 |
| 004ce500 | `sub_4CE500` | anonymous:other-strings | pure-helper | IAT:StrCmpNA,StrStrA; ->413550,413420 |
| 004cfdbe | `sub_4CFDBE` | anonymous:no-strings | pure-helper |  |
| 004cfe30 | `sub_4CFE30` | anonymous:no-strings | pure-helper | ->4cfea0,411350 |
| 004cfea0 | `sub_4CFEA0` | anonymous:no-strings | pure-helper | ->4b5920,43faf0 |
| 004cfff0 | `sub_4CFFF0` | anonymous:no-strings | pure-helper |  |
| 004d00a0 | `sub_4D00A0` | anonymous:no-strings | pure-helper | ->50d1a0,4cfae0 |
| 004d06e0 | `sub_4D06E0` | anonymous:other-strings | ui-window | IAT:SendMessageA,MessageBoxA; ->413550,4765b0 |
| 004d1e90 | `sub_4D1E90` | anonymous:no-strings | ui-window | IAT:SendMessageA,IsWindow; ->47af00,47be70 |
| 004d21f0 | `sub_4D21F0` | product | pure-helper | ->412da0,413740 |
| 004d2290 | `sub_4D2290` | anonymous:other-strings | pure-helper | ->413550,462040 |
| 004d2588 | `sub_4D2588` | anonymous:no-strings | pure-helper | ->4cfe30 |
| 004d25a0 | `sub_4D25A0` | anonymous:no-strings | pure-helper |  |
| 004d25b0 | `sub_4D25B0` | anonymous:no-strings | pure-helper | ->42b260,50d0e0 |
| 004d2620 | `sub_4D2620` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 004d2bb0 | `sub_4D2BB0` | anonymous:no-strings | pure-helper | ->444f80 |
| 004d2bc6 | `sub_4D2BC6` | anonymous:no-strings | pure-helper | ->4d25b0 |
| 004d2be0 | `sub_4D2BE0` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 004d30e7 | `sub_4D30E7` | anonymous:no-strings | pure-helper | ->413c90,4b0360 |
| 004d3820 | `sub_4D3820` | anonymous:no-strings | pure-helper | ->4d38e8,4d38e8 |
| 004d39e0 | `sub_4D39E0` | anonymous:no-strings | pure-helper | ->411350 |
| 004d3a20 | `sub_4D3A20` | anonymous:no-strings | pure-helper |  |
| 004d3a30 | `sub_4D3A30` | anonymous:no-strings | pure-helper | IAT:??0CxImage@@QAE@I@Z; ->413c90,413c90 |
| 004d3b30 | `sub_4D3B30` | anonymous:no-strings | ui-window | IAT:?Destroy@CxImage@@QAE_NXZ,IsWindow,SendMessageA; ->4d3b70,411350 |
| 004d3ce0 | `sub_4D3CE0` | anonymous:other-strings | ui-window | IAT:InvalidateRect; ->4d3d5b,4d4880 |
| 004d3dd0 | `sub_4D3DD0` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA; ->4d4880,4d4420 |
| 004d3e60 | `sub_4D3E60` | anonymous:no-strings | pure-helper | ->4d62a0,4d62a0 |
| 004d3ff0 | `sub_4D3FF0` | anonymous:no-strings | pure-helper | ->4d4c80 |
| 004d4080 | `sub_4D4080` | anonymous:no-strings | ui-window | IAT:?IsValid@CxImage@@QBE_NXZ,?Draw@CxImage@@QAEHPAUHDC__@@HHHHPAUtagRECT@@_N2@Z,IsWindow; ->4d49a0,4d4d70 |
| 004d4420 | `sub_4D4420` | anonymous:no-strings | ui-window | IAT:IsWindow,MulDiv,SendMessageA; ->4d4485,4d453c |
| 004d4770 | `sub_4D4770` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,GetClientRect; ->4d477e,56e7e0 |
| 004d4930 | `sub_4D4930` | anonymous:other-strings | ui-window | IAT:?IsValid@CxImage@@QBE_NXZ,?Destroy@CxImage@@QAE_NXZ,FindResourceA; ->4d4b2c,4d4bff |
| 004d4c80 | `sub_4D4C80` | anonymous:no-strings | ui-window|gdi-draw | IAT:IsWindow,GetDeviceCaps,InflateRect; ->4d4ca7,4d49a0 |
| 004d5280 | `sub_4D5280` | anonymous:no-strings | ui-window | IAT:IsWindow,PtInRect; ->4d52a4,4d4a80 |
| 004d5330 | `sub_4D5330` | anonymous:no-strings | ui-window | IAT:SetCapture,ReleaseCapture,IsWindow; ->4d5280,4d4c80 |
| 004d5720 | `sub_4D5720` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar; ->4d5c50,4d5e20 |
| 004d5960 | `sub_4D5960` | anonymous:no-strings | pure-helper | ->4d6580,4d65e0 |
| 004d5b50 | `sub_4D5B50` | anonymous:no-strings | pure-helper | IAT:WideCharToMultiByte; ->412da0,4d5c1b |
| 004d5c50 | `sub_4D5C50` | anonymous:no-strings | pure-helper | ->412c30,4d5e20 |
| 004d5e80 | `?CopyChars@?$CSimpleStringT@_W$0A@@ATL@@SAXPA_WIPB_WH@Z` | library:atl | library |  |
| 004d5f40 | `sub_4D5F40` | anonymous:no-strings | pure-helper | ->4d5d00,4d5e20 |
| 004d6100 | `sub_4D6100` | anonymous:no-strings | pure-helper | IAT:MessageBeep |
| 004d6110 | `sub_4D6110` | anonymous:no-strings | pure-helper | IAT:MessageBeep |
| 004d62a0 | `sub_4D62A0` | anonymous:no-strings | pure-helper | ->4d6720,4d72f0 |
| 004d64c0 | `sub_4D64C0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->4d7430,4d7320 |
| 004d6580 | `sub_4D6580` | anonymous:no-strings | ui-window|clipboard | IAT:SendMessageA,OpenClipboard,EmptyClipboard; ->4d65e0,4d64c0 |
| 004d6720 | `sub_4D6720` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->4d7430,4d7320 |
| 004d6830 | `sub_4D6830` | anonymous:no-strings | pure-helper |  |
| 004d68c0 | `sub_4D68C0` | anonymous:no-strings | pure-helper | ->4d694c,4139f0 |
| 004d6a30 | `sub_4D6A30` | anonymous:no-strings | pure-helper | ->4d6b50,4c9260 |
| 004d6b50 | `sub_4D6B50` | anonymous:no-strings | pure-helper | ->4139f0,413c90 |
| 004d6ca0 | `sub_4D6CA0` | anonymous:no-strings | pure-helper | ->4d6d5c,4d6d0e |
| 004d72f0 | `sub_4D72F0` | anonymous:no-strings | pure-helper |  |
| 004d7320 | `sub_4D7320` | anonymous:no-strings | ui-window|clipboard | IAT:HideCaret,ShowCaret,SendMessageA; ->413c90,4b02f0 |
| 004d7900 | `sub_4D7900` | anonymous:no-strings | pure-helper | ->4d797f |
| 004d79f0 | `sub_4D79F0` | anonymous:no-strings | pure-helper | ->4d62a0,4d62a0 |
| 004d7b70 | `sub_4D7B70` | anonymous:other-strings | pure-helper | ->4b0360,4b5040 |
| 004d7f80 | `sub_4D7F80` | anonymous:other-strings | pure-helper | ->4d7fc9,4d7bb0 |
| 004d8a4f | `sub_4D8A4F` | anonymous:other-strings | file-io | IAT:CreateDirectoryA; ->413c90,4b0090 |
| 004d911a | `sub_4D911A` | anonymous:other-strings | pure-helper | IAT:CLSIDFromString; ->413c90,4afff0 |
| 004d9e00 | `sub_4D9E00` | anonymous:other-strings | pure-helper | ->427460,426d70 |
| 004da530 | `unknown_libname_96` | anonymous:no-strings | pure-helper | ->413910,4b5500 |
| 004da9b0 | `sub_4DA9B0` | anonymous:no-strings | pure-helper |  |
| 004dac30 | `sub_4DAC30` | anonymous:no-strings | pure-helper | IAT:SysFreeString,VariantClear; ->4dac7e,413420 |
| 004dafc0 | `sub_4DAFC0` | anonymous:no-strings | pure-helper |  |
| 004dafd0 | `sub_4DAFD0` | anonymous:no-strings | pure-helper | ->436260,473720 |
| 004db110 | `sub_4DB110` | anonymous:no-strings | pure-helper | ->4db180,411350 |
| 004db180 | `sub_4DB180` | anonymous:no-strings | pure-helper | ->473690,4b5920 |
| 004db200 | `sub_4DB200` | anonymous:no-strings | pure-helper |  |
| 004db210 | `sub_4DB210` | anonymous:no-strings | pure-helper |  |
| 004db230 | `sub_4DB230` | product | pure-helper | ->4db790,4b0360 |
| 004db7d0 | `nullsub_35` | anonymous:no-strings | ui-window | IAT:CreateSolidBrush,GetParent,SendMessageA; ->415310,4db790 |
| 004dbbf0 | `sub_4DBBF0` | anonymous:no-strings | pure-helper | ->4dbc50,413740 |
| 004dc060 | `?SetActiveInMDITabGroup@CMFCTabCtrl@@QAEXH@Z` | library:mfc | library |  |
| 004dc070 | `sub_4DC070` | anonymous:no-strings | pure-helper |  |
| 004dc080 | `sub_4DC080` | anonymous:no-strings | pure-helper |  |
| 004dc090 | `sub_4DC090` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004dc0d0 | `sub_4DC0D0` | anonymous:no-strings | pure-helper | ->4b0360 |
| 004dc220 | `sub_4DC220` | anonymous:no-strings | pure-helper | ->4e5240 |
| 004dc310 | `sub_4DC310` | anonymous:no-strings | pure-helper |  |
| 004dc320 | `sub_4DC320` | anonymous:no-strings | pure-helper | ->4e5660,411350 |
| 004dc370 | `sub_4DC370` | anonymous:no-strings | pure-helper |  |
| 004dc3a0 | `sub_4DC3A0` | anonymous:no-strings | pure-helper | ->4b5210,4e9680 |
| 004dc400 | `sub_4DC400` | anonymous:other-strings | pure-helper | ->4dc46f,4dc4bf |
| 004dc810 | `sub_4DC810` | anonymous:no-strings | pure-helper |  |
| 004dcc70 | `sub_4DCC70` | anonymous:other-strings | pure-helper | ->4dcdc1,503ed0 |
| 004ddae0 | `sub_4DDAE0` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 004ddb30 | `sub_4DDB30` | anonymous:no-strings | pure-helper | ->468ea0,4ddbf6 |
| 004ddce0 | `sub_4DDCE0` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 004ddd80 | `sub_4DDD80` | anonymous:other-strings | ui-window | IAT:SendMessageA,MessageBoxA; ->4ddd94,468ea0 |
| 004de4e4 | `sub_4DE4E4` | anonymous:no-strings | pure-helper | ->413c90,4de70a |
| 004de9f0 | `sub_4DE9F0` | anonymous:other-strings | pure-helper | ->56cd30 |
| 004dec50 | `sub_4DEC50` | anonymous:no-strings | pure-helper | ->4dec90,411350 |
| 004dec90 | `sub_4DEC90` | anonymous:no-strings | pure-helper | ->4b5920,4b5920 |
| 004dee30 | `sub_4DEE30` | anonymous:no-strings | pure-helper |  |
| 004def30 | `sub_4DEF30` | anonymous:no-strings | pure-helper | ->50d1a0,4e03f0 |
| 004df4a0 | `sub_4DF4A0` | anonymous:other-strings | ui-window | IAT:MessageBoxA,SendMessageA; ->413550,4e03f0 |
| 004e0287 | `sub_4E0287` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->413c90,47b820 |
| 004e03f0 | `sub_4E03F0` | anonymous:no-strings | pure-helper | ->4e05bb,4e05fd |
| 004e0620 | `sub_4E0620` | anonymous:no-strings | ui-window | IAT:SendMessageA,IsWindow; ->562d90,562f80 |
| 004e0840 | `sub_4E0840` | product | pure-helper | ->412da0,413740 |
| 004e0b30 | `sub_4E0B30` | anonymous:no-strings | pure-helper |  |
| 004e0b40 | `sub_4E0B40` | anonymous:no-strings | pure-helper | ->4e0b80,411350 |
| 004e0b80 | `sub_4E0B80` | anonymous:no-strings | pure-helper | ->4b50d0,4b50d0 |
| 004e0c40 | `sub_4E0C40` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 004e0c70 | `sub_4E0C70` | anonymous:no-strings | pure-helper | ->413740,413740 |
| 004e0d90 | `sub_4E0D90` | anonymous:no-strings | ui-window | IAT:IsWindow,RedrawWindow; ->4f74c0,4e0dfb |
| 004e0e90 | `sub_4E0E90` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,RedrawWindow; ->4e0f1d,56d1e0 |
| 004e1330 | `sub_4E1330` | anonymous:no-strings | pure-helper | ->4e1350,4e1100 |
| 004e1350 | `sub_4E1350` | anonymous:no-strings | pure-helper | ->468ea0,4e1350 |
| 004e13e0 | `sub_4E13E0` | anonymous:no-strings | pure-helper | ->468ea0,4e0ae0 |
| 004e15e0 | `sub_4E15E0` | anonymous:other-strings | ui-window | IAT:SendMessageA,MessageBoxA; ->412da0,413740 |
| 004e2380 | `sub_4E2380` | anonymous:no-strings | pure-helper | ->4c1980 |
| 004e23a0 | `sub_4E23A0` | anonymous:no-strings | pure-helper | ->4e0b40 |
| 004e23b0 | `sub_4E23B0` | anonymous:no-strings | network | IAT:WSAStringToAddressA |
| 004e2460 | `sub_4E2460` | anonymous:no-strings | pure-helper |  |
| 004e24c0 | `sub_4E24C0` | anonymous:no-strings | pure-helper | ->4e2500,411350 |
| 004e2500 | `sub_4E2500` | anonymous:no-strings | pure-helper | ->4b5920,4b5920 |
| 004e26b0 | `sub_4E26B0` | anonymous:no-strings | pure-helper |  |
| 004e2750 | `sub_4E2750` | anonymous:other-strings | gdi-draw | IAT:GetObjectA,CreateFontIndirectA; ->50d1a0,4bd3e0 |
| 004e2c30 | `sub_4E2C30` | anonymous:other-strings | ui-window | IAT:SendMessageA,MessageBoxA,IsWindow; ->413550,468ea0 |
| 004e3c20 | `sub_4E3C20` | product | pure-helper | ->412da0,413740 |
| 004e3ec0 | `sub_4E3EC0` | anonymous:no-strings | pure-helper | ->4e3f00,411350 |
| 004e4020 | `sub_4E4020` | anonymous:no-strings | pure-helper |  |
| 004e40a0 | `sub_4E40A0` | anonymous:no-strings | pure-helper |  |
| 004e40b0 | `sub_4E40B0` | anonymous:no-strings | pure-helper |  |
| 004e4130 | `sub_4E4130` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->4e4140,4b5840 |
| 004e4618 | `nullsub_36` | anonymous:no-strings | ui-window | IAT:IsWindow; ->413c90,567ba0 |
| 004e4830 | `sub_4E4830` | anonymous:no-strings | pure-helper | ->4e4870,411350 |
| 004e4970 | `sub_4E4970` | anonymous:no-strings | pure-helper |  |
| 004e4a10 | `sub_4E4A10` | anonymous:no-strings | pure-helper |  |
| 004e4a20 | `sub_4E4A20` | anonymous:no-strings | ui-window | IAT:IsWindow; ->4e4aa0,4e4aa0 |
| 004e5030 | `sub_4E5030` | anonymous:no-strings | pure-helper | ->461990,41d200 |
| 004e5130 | `sub_4E5130` | anonymous:no-strings | pure-helper |  |
| 004e51a0 | `sub_4E51A0` | anonymous:no-strings | pure-helper | ->4afff0,413c90 |
| 004e5230 | `sub_4E5230` | anonymous:no-strings | pure-helper |  |
| 004e5240 | `sub_4E5240` | anonymous:no-strings | pure-helper | ->4c16b0,4ea080 |
| 004e5530 | `sub_4E5530` | anonymous:no-strings | pure-helper | ->4e5660,411350 |
| 004e5660 | `sub_4E5660` | anonymous:no-strings | pure-helper | IAT:SetWindowLongA,LoadCursorA,LoadBitmapW; ->4ebc60,4e98d0 |
| 004e5c50 | `sub_4E5C50` | anonymous:no-strings | pure-helper |  |
| 004e5c60 | `sub_4E5C60` | anonymous:other-strings | pure-helper | ->4b5210,4e9680 |
| 004e6100 | `sub_4E6100` | anonymous:no-strings | pure-helper |  |
| 004e61a0 | `sub_4E61A0` | anonymous:no-strings | pure-helper | IAT:EnableScrollBar; ->4e61cc |
| 004e61f0 | `sub_4E61F0` | anonymous:no-strings | pure-helper |  |
| 004e6280 | `sub_4E6280` | anonymous:no-strings | pure-helper | ->412da0,413740 |
| 004e63a0 | `sub_4E63A0` | anonymous:no-strings | pure-helper |  |
| 004e6400 | `sub_4E6400` | anonymous:other-strings | ui-window | IAT:GetWindowLongA,IsWindow; ->4afff0,413c90 |
| 004e6560 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z_3` | library:cpp-other | library | ->4e64e0,4e6a90 |
| 004e68e0 | `sub_4E68E0` | anonymous:no-strings | pure-helper | ->4e6910,4e6910 |
| 004e6a90 | `sub_4E6A90` | anonymous:other-strings | pure-helper | ->4e6ab6,4e6a90 |
| 004e7064 | `sub_4E7064` | anonymous:no-strings | pure-helper | IAT:lstrcmpiA,StrCmpNIA,StrStrIA; ->413c90,4600a0 |
| 004e7348 | `nullsub_38` | anonymous:no-strings | pure-helper | ->4e9a10,430310 |
| 004e771e | `sub_4E771E` | library:stl | library | ->466b70,466b70 |
| 004e7b30 | `sub_4E7B30` | anonymous:no-strings | pure-helper | ->4e7ba0,4e7ba0 |
| 004e7ba0 | `sub_4E7BA0` | anonymous:no-strings | pure-helper | ->4e6a90,4e7f30 |
| 004e7db0 | `sub_4E7DB0` | anonymous:no-strings | pure-helper | ->4e6ae0,4e7e7e |
| 004e7f30 | `sub_4E7F30` | anonymous:no-strings | pure-helper | ->473720,4e8450 |
| 004e80a0 | `sub_4E80A0` | anonymous:no-strings | pure-helper | ->4e9ba0,4e812b |
| 004e8190 | `sub_4E8190` | anonymous:no-strings | pure-helper | ->4e80d0,4c15f0 |
| 004e8350 | `sub_4E8350` | anonymous:no-strings | pure-helper | ->473720,4e8450 |
| 004e8450 | `sub_4E8450` | anonymous:no-strings | pure-helper | ->4e8450,4c15f0 |
| 004e8540 | `sub_4E8540` | anonymous:no-strings | pure-helper | ->4e97a0,4e8580 |
| 004e8cc0 | `sub_4E8CC0` | anonymous:no-strings | ui-window | IAT:IsRectEmpty,InvalidateRect; ->4e8e23,4e8e34 |
| 004e9060 | `sub_4E9060` | anonymous:no-strings | ui-window | IAT:SetTimer,KillTimer,IsWindowVisible; ->4e90e0 |
| 004e90e0 | `sub_4E90E0` | anonymous:no-strings | pure-helper | ->4e9122,4e9253 |
| 004e92e0 | `sub_4E92E0` | anonymous:no-strings | ui-window | IAT:IsWindowVisible; ->4e90e0 |
| 004e9390 | `sub_4E9390` | anonymous:no-strings | pure-helper | ->4c15f0 |
| 004e9410 | `sub_4E9410` | anonymous:no-strings | ui-window | IAT:IsWindow; ->4e9430,4e9495 |
| 004e9710 | `sub_4E9710` | anonymous:no-strings | pure-helper | ->4e9a10,430310 |
| 004e97a0 | `sub_4E97A0` | anonymous:no-strings | pure-helper | ->4e97c5,4c16d0 |
| 004e9810 | `sub_4E9810` | anonymous:no-strings | pure-helper |  |
| 004e9870 | `sub_4E9870` | anonymous:no-strings | pure-helper | ->4e9ba0 |
| 004e9890 | `sub_4E9890` | anonymous:no-strings | pure-helper | ->4e9890,4e95f0 |
| 004e99c0 | `sub_4E99C0` | anonymous:no-strings | pure-helper | ->4e99c0,4e77c0 |
| 004e9a10 | `sub_4E9A10` | anonymous:no-strings | pure-helper | ->430310,4e9a57 |
| 004e9a70 | `sub_4E9A70` | anonymous:no-strings | pure-helper | ->4e9a70,4b5210 |
| 004ea010 | `sub_4EA010` | anonymous:no-strings | pure-helper |  |
| 004ea040 | `sub_4EA040` | anonymous:no-strings | pure-helper |  |
| 004ea060 | `sub_4EA060` | anonymous:no-strings | pure-helper |  |
| 004ea080 | `sub_4EA080` | anonymous:no-strings | pure-helper |  |
| 004ea0a0 | `sub_4EA0A0` | anonymous:no-strings | pure-helper | ->4ea010 |
| 004ea0c0 | `sub_4EA0C0` | anonymous:no-strings | pure-helper |  |
| 004ea0e0 | `sub_4EA0E0` | anonymous:no-strings | pure-helper |  |
| 004ea0f0 | `sub_4EA0F0` | anonymous:no-strings | pure-helper | ->4ea420,461990 |
| 004ea3e0 | `sub_4EA3E0` | anonymous:no-strings | pure-helper |  |
| 004ea400 | `sub_4EA400` | anonymous:no-strings | pure-helper |  |
| 004ea420 | `sub_4EA420` | anonymous:no-strings | pure-helper |  |
| 004ea440 | `sub_4EA440` | anonymous:no-strings | pure-helper | ->4e77c0 |
| 004ea460 | `sub_4EA460` | library:stl | library | ->4ea4b6,4ea4b6 |
| 004ea690 | `sub_4EA690` | anonymous:no-strings | pure-helper | ->4eb290,4eb310 |
| 004ea960 | `sub_4EA960` | anonymous:no-strings | pure-helper | ->4ea420,413420 |
| 004eb290 | `sub_4EB290` | anonymous:no-strings | pure-helper |  |
| 004eb2b0 | `sub_4EB2B0` | anonymous:no-strings | pure-helper |  |
| 004eb2d0 | `sub_4EB2D0` | anonymous:no-strings | pure-helper |  |
| 004eb2f0 | `sub_4EB2F0` | anonymous:no-strings | pure-helper |  |
| 004eb310 | `sub_4EB310` | library:stl | library | ->4eb366,4eb366 |
| 004eb6b0 | `sub_4EB6B0` | library:stl | library | ->4eb703,4eb703 |
| 004eb940 | `sub_4EB940` | library:stl | library | ->4eb993,4eb993 |
| 004ebc00 | `sub_4EBC00` | anonymous:no-strings | pure-helper |  |
| 004ebc10 | `sub_4EBC10` | anonymous:no-strings | pure-helper |  |
| 004ebc20 | `sub_4EBC20` | anonymous:no-strings | pure-helper | ->4ebc60,411350 |
| 004ebc60 | `sub_4EBC60` | anonymous:no-strings | pure-helper | ->4b5920,4b5920 |
| 004ebcc0 | `sub_4EBCC0` | anonymous:no-strings | ui-window | IAT:CreateSolidBrush,GetClientRect,IsWindow; ->4ebddd,4f3450 |
| 004ec190 | `sub_4EC190` | anonymous:no-strings | pure-helper |  |
| 004ec1a0 | `sub_4EC1A0` | anonymous:no-strings | pure-helper | ->4e5240 |
| 004ec2c0 | `sub_4EC2C0` | anonymous:no-strings | pure-helper |  |
| 004ec2d0 | `sub_4EC2D0` | anonymous:no-strings | pure-helper | ->4e5660,411350 |
| 004ec320 | `sub_4EC320` | anonymous:no-strings | pure-helper |  |
| 004ec350 | `sub_4EC350` | anonymous:no-strings | pure-helper | ->4b5210,4e9680 |
| 004ec3b0 | `sub_4EC3B0` | anonymous:other-strings | pure-helper | ->4ec41f,4ec46f |
| 004ecf60 | `sub_4ECF60` | anonymous:other-strings | pure-helper | ->503400,503470 |
| 004ee010 | `sub_4EE010` | anonymous:no-strings | pure-helper | ->4e5240,4c16b0 |
| 004ee0f0 | `sub_4EE0F0` | anonymous:no-strings | pure-helper |  |
| 004ee100 | `sub_4EE100` | anonymous:other-strings | pure-helper |  |
| 004ee110 | `sub_4EE110` | anonymous:no-strings | pure-helper | ->4f0130,4e5660 |
| 004ee190 | `sub_4EE190` | anonymous:no-strings | pure-helper | ->4ee200,4ee250 |
| 004ee300 | `sub_4EE300` | anonymous:no-strings | pure-helper |  |
| 004ee4c0 | `sub_4EE4C0` | anonymous:other-strings | pure-helper | ->4c15f0,4ee5a8 |
| 004ef8d0 | `sub_4EF8D0` | anonymous:no-strings | pure-helper | ->4f0080 |
| 004ef950 | `sub_4EF950` | anonymous:no-strings | pure-helper | ->4b5210,4e9680 |
| 004efd40 | `sub_4EFD40` | anonymous:other-strings | pure-helper | ->4bcf60,4efdc5 |
| 004f0047 | `sub_4F0047` | anonymous:no-strings | pure-helper | ->4f0130,413c90 |
| 004f00e0 | `sub_4F00E0` | anonymous:no-strings | pure-helper | ->4f0113,413c90 |
| 004f0290 | `sub_4F0290` | anonymous:no-strings | pure-helper | ->4c1980,4b0360 |
| 004f06b0 | `sub_4F06B0` | library:stl | library | IAT:GetObjectA,CreateFontIndirectA; ->4f0706,4f0706 |
| 004f0d20 | `sub_4F0D20` | anonymous:no-strings | pure-helper | IAT:GetCurrentObject,GetTextExtentPoint32W; ->4f0d48,4f0c80 |
| 004f1030 | `sub_4F1030` | anonymous:other-strings | pure-helper | ->411350,413740 |
| 004f14d0 | `sub_4F14D0` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 004f16e0 | `sub_4F16E0` | anonymous:no-strings | pure-helper | ->4b0360,4f0c80 |
| 004f1a40 | `sub_4F1A40` | anonymous:no-strings | gdi-draw | IAT:IsRectEmpty,RoundRect,DrawTextW; ->4bced0,4f1b16 |
| 004f2220 | `sub_4F2220` | anonymous:no-strings | pure-helper | ->4bacc0,413740 |
| 004f25b0 | `sub_4F25B0` | anonymous:no-strings | pure-helper | ->4b0360 |
| 004f25e0 | `sub_4F25E0` | anonymous:no-strings | pure-helper |  |
| 004f2620 | `sub_4F2620` | anonymous:no-strings | pure-helper | ->411350 |
| 004f2790 | `sub_4F2790` | anonymous:no-strings | pure-helper |  |
| 004f27a0 | `sub_4F27A0` | anonymous:no-strings | pure-helper |  |
| 004f27b0 | `sub_4F27B0` | anonymous:no-strings | pure-helper | IAT:CloseHandle; ->41bc40,4f288e |
| 004f2b30 | `sub_4F2B30` | anonymous:no-strings | pure-helper | ->4f2b70,411350 |
| 004f2b70 | `sub_4F2B70` | anonymous:no-strings | pure-helper | ->565740,4b5920 |
| 004f2c10 | `sub_4F2C10` | anonymous:no-strings | pure-helper |  |
| 004f2c30 | `sub_4F2C30` | anonymous:no-strings | ui-window | IAT:IsWindow; ->565250,459d60 |
| 004f2da0 | `??_9CNewTypeDlg@@$BBIA@AE_2` | library:cpp-other | library |  |
| 004f2db0 | `?OnReset@CPropertyPage@@UAEXXZ` | library:mfc | library | IAT:GetClassNameA,GetStockObject,GetCursorPos; ->4139f0,413c90 |
| 004f31a0 | `sub_4F31A0` | anonymous:no-strings | ui-window|sync-thread | IAT:EnterCriticalSection,SetEvent,IsWindow; ->4f2a50,411350 |
| 004f32cc | `sub_4F32CC` | product | registry-config|network|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,CreateEventA; ->4f3322,4f3310 |
| 004f4230 | `sub_4F4230` | product | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,CloseHandle; ->415550,416d40 |
| 004f4f12 | `sub_4F4F12` | anonymous:no-strings | sync-thread | IAT:CreateThread; ->413c90,4f4fad |
| 004f53a0 | `nullsub_41` | product | pure-helper | ->413c90,413c90 |
| 004f58c7 | `sub_4F58C7` | product | pure-helper | ->413c90,483a10 |
| 004f6054 | `nullsub_42` | anonymous:other-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,CreateThread; ->413c90,483850 |
| 004f6500 | `sub_4F6500` | product | network | IAT:GetUserNameA,gethostbyname,InternetCrackUrlA; ->483850,413550 |
| 004f6f6a | `sub_4F6F6A` | anonymous:other-strings | pure-helper | ->4f6f3c,4f6f34 |
| 004f73e0 | `sub_4F73E0` | anonymous:other-strings | pure-helper | ->41d5d0,4f745c |
| 004f74c0 | `sub_4F74C0` | product | pure-helper | ->4f7547,4f3410 |
| 004f79e0 | `sub_4F79E0` | anonymous:no-strings | pure-helper | ->4b0090,413c90 |
| 004f7c92 | `sub_4F7C92` | anonymous:no-strings | pure-helper | ->4f2b30 |
| 004f7ca0 | `?GetApplicationRecoveryPingInterval@CWinApp@@UAEKXZ` | library:cpp-other | library |  |
| 004f7cb0 | `?RestoreAutosavedFilesAtRestart@CWinApp@@UBEHXZ` | library:cpp-other | library |  |
| 004f7cc0 | `?ReopenPreviousFilesAtRestart@CWinApp@@UBEHXZ` | library:cpp-other | library |  |
| 004f7cd0 | `?SupportsAutosaveAtInterval@CWinApp@@UBEHXZ` | library:cpp-other | library |  |
| 004f7ce0 | `?SupportsAutosaveAtRestart@CWinApp@@UBEHXZ` | library:cpp-other | library |  |
| 004f7cf0 | `?SupportsApplicationRecovery@CWinApp@@UBEHXZ` | library:cpp-other | library |  |
| 004f7d00 | `?SupportsRestartManager@CWinApp@@UBEHXZ` | library:cpp-other | library |  |
| 004f7d10 | `sub_4F7D10` | anonymous:no-strings | pure-helper |  |
| 004f7d80 | `sub_4F7D80` | anonymous:other-strings | pure-helper | IAT:VarUdateFromDate; ->4f7daa,413c90 |
| 004f809f | `sub_4F809F` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar,VarDateFromStr; ->413c90,4f8480 |
| 004f82d7 | `sub_4F82D7` | anonymous:no-strings | pure-helper | IAT:SystemTimeToVariantTime,VariantTimeToSystemTime; ->413c90,4f840e |
| 004f8480 | `sub_4F8480` | anonymous:no-strings | pure-helper | ->493ba0,4f8512 |
| 004f8540 | `sub_4F8540` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 004f8590 | `sub_4F8590` | anonymous:no-strings | pure-helper |  |
| 004f85a0 | `sub_4F85A0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->468ea0,4f8680 |
| 004f87a0 | `sub_4F87A0` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 004f8840 | `sub_4F8840` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->4f8854 |
| 004f8870 | `sub_4F8870` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->413420,4f88f5 |
| 004f8970 | `sub_4F8970` | anonymous:no-strings | pure-helper | ->4f8c30,412da0 |
| 004f8c17 | `sub_4F8C17` | anonymous:no-strings | pure-helper | ->413c90,4f8e57 |
| 004f90db | `sub_4F90DB` | anonymous:no-strings | pure-helper | ->4f8540 |
| 004f90f0 | `sub_4F90F0` | anonymous:no-strings | pure-helper | ->4f9130,411350 |
| 004f9130 | `sub_4F9130` | anonymous:no-strings | pure-helper | ->4b5920,44e9a0 |
| 004f9260 | `sub_4F9260` | anonymous:no-strings | pure-helper |  |
| 004f92e0 | `sub_4F92E0` | anonymous:no-strings | pure-helper | ->50d1a0,4f95f5 |
| 004f9820 | `sub_4F9820` | anonymous:no-strings | pure-helper | ->413550,476520 |
| 004f98a0 | `sub_4F98A0` | anonymous:other-strings | ui-window | IAT:SendMessageA,MessageBoxA; ->4fa310,4fa310 |
| 004fa0a0 | `sub_4FA0A0` | anonymous:no-strings | ui-window | IAT:SendMessageA,IsWindow; ->47b200,47c1c0 |
| 004fa270 | `sub_4FA270` | product | pure-helper | ->412da0,413740 |
| 004fab50 | `sub_4FAB50` | anonymous:other-strings | pure-helper | ->56cd30,56cd30 |
| 004fae70 | `sub_4FAE70` | anonymous:no-strings | pure-helper | ->4faeb0,411350 |
| 004faeb0 | `sub_4FAEB0` | anonymous:no-strings | pure-helper | ->5005f0,500910 |
| 004fb010 | `sub_4FB010` | anonymous:no-strings | pure-helper |  |
| 004fb100 | `sub_4FB100` | anonymous:other-strings | pure-helper | ->4b6f00,4fb17a |
| 004fbd00 | `sub_4FBD00` | anonymous:other-strings | network|ui-window|sync-thread | IAT:InternetCrackUrlA,MessageBoxA,EnterCriticalSection; ->412da0,413740 |
| 004fca50 | `sub_4FCA50` | product | pure-helper | IAT:CreatePopupMenu; ->4fda60,413550 |
| 004fd340 | `sub_4FD340` | product | pure-helper | IAT:CreatePopupMenu; ->413550,4fd533 |
| 004fd5b0 | `sub_4FD5B0` | anonymous:no-strings | network|ui-window | IAT:InternetCrackUrlA,OffsetRect,SendMessageA; ->4fda60,4b8e90 |
| 004fd920 | `sub_4FD920` | anonymous:other-strings | ui-window | IAT:KillTimer,SetTimer,PostMessageA; ->56cd30,55f5d0 |
| 004fe5a0 | `sub_4FE5A0` | anonymous:other-strings | ui-window|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,SendMessageA; ->4b8cd0,4b8cd0 |
| 004ff090 | `sub_4FF090` | anonymous:other-strings | network|ui-window | IAT:WinHttpOpen,WinHttpQueryHeaders,WinHttpReadData; ->413c90,4f6330 |
| 00500040 | `sub_500040` | anonymous:no-strings | ui-window | IAT:GetParent,SendMessageA,GetBkColor; ->50010a,4fff60 |
| 00500560 | `sub_500560` | anonymous:no-strings | pure-helper | ->5005f0,411350 |
| 005005b0 | `sub_5005B0` | anonymous:no-strings | pure-helper | ->411350 |
| 005005f0 | `sub_5005F0` | anonymous:no-strings | pure-helper | ->4b5920 |
| 005006b0 | `sub_5006B0` | anonymous:no-strings | pure-helper |  |
| 00500700 | `sub_500700` | anonymous:no-strings | pure-helper |  |
| 00500710 | `sub_500710` | anonymous:no-strings | ui-window | IAT:SendMessageA,GetParent,PostMessageA; ->500845,56d1e0 |
| 005008a7 | `sub_5008A7` | anonymous:no-strings | pure-helper | ->500560 |
| 005008c0 | `sub_5008C0` | anonymous:no-strings | pure-helper |  |
| 005008d0 | `sub_5008D0` | anonymous:no-strings | pure-helper | ->500910,411350 |
| 00500910 | `sub_500910` | anonymous:no-strings | pure-helper | ->4b5920 |
| 005009c0 | `sub_5009C0` | anonymous:no-strings | pure-helper |  |
| 005009f0 | `sub_5009F0` | anonymous:no-strings | pure-helper |  |
| 00500a00 | `sub_500A00` | anonymous:other-strings | network|ui-window | IAT:GetParent,PostMessageA,IsWindow; ->500a75,56d1e0 |
| 00501261 | `sub_501261` | anonymous:other-strings | network | IAT:InternetCrackUrlA; ->413c90,501648 |
| 00501680 | `sub_501680` | anonymous:other-strings | pure-helper | ->5016ce,502b20 |
| 00502e60 | `sub_502E60` | anonymous:other-strings | pure-helper | ->502f1b,412da0 |
| 00503340 | `sub_503340` | anonymous:no-strings | pure-helper | ->413c90,503447 |
| 005034c4 | `sub_5034C4` | anonymous:no-strings | pure-helper | ->4b0360,5035aa |
| 00503871 | `sub_503871` | anonymous:no-strings | pure-helper | ->413c90,4b02f0 |
| 00503b82 | `sub_503B82` | product | pure-helper | ->413c90,413420 |
| 00503d40 | `sub_503D40` | anonymous:no-strings | pure-helper | ->503b90,503b90 |
| 00503e30 | `sub_503E30` | anonymous:other-strings | pure-helper | ->503e82,503e82 |
| 00504b43 | `sub_504B43` | anonymous:no-strings | pure-helper | ->422120,420af0 |
| 00504c40 | `sub_504C40` | anonymous:other-strings | pure-helper | ->413550,504e4b |
| 005056f0 | `sub_5056F0` | anonymous:other-strings | pure-helper | ->4227a0,413550 |
| 00505aa0 | `sub_505AA0` | anonymous:other-strings | pure-helper | ->505bb0,505bb0 |
| 00506240 | `sub_506240` | anonymous:no-strings | pure-helper | ->5056f0 |
| 00506270 | `sub_506270` | anonymous:no-strings | pure-helper |  |
| 005062f0 | `sub_5062F0` | anonymous:no-strings | pure-helper | ->415310 |
| 00506320 | `sub_506320` | anonymous:no-strings | pure-helper |  |
| 005063c0 | `sub_5063C0` | anonymous:no-strings | pure-helper | ->424520,41bf30 |
| 00506670 | `sub_506670` | anonymous:no-strings | pure-helper | ->506270 |
| 00506678 | `sub_506678` | anonymous:other-strings | pure-helper | ->506240,507130 |
| 00507483 | `sub_507483` | anonymous:no-strings | pure-helper | ->413c90,413550 |
| 005079d0 | `sub_5079D0` | product | pure-helper | ->5078f0,507490 |
| 00507a70 | `sub_507A70` | product | pure-helper | ->507490,507490 |
| 00507b60 | `sub_507B60` | anonymous:other-strings | pure-helper | ->412930,412930 |
| 00507eda | `sub_507EDA` | anonymous:other-strings | pure-helper | IAT:MessageBoxA,GetFileAttributesA; ->413c90,4136e0 |
| 00509e64 | `nullsub_46` | product | pure-helper | ->413c90,413c70 |
| 0050a9d0 | `sub_50A9D0` | anonymous:no-strings | pure-helper | ->50b100,50ae5e |
| 0050afc0 | `sub_50AFC0` | anonymous:no-strings | pure-helper | ->4878a0,430310 |
| 0050b0a0 | `sub_50B0A0` | anonymous:no-strings | pure-helper | ->50b370 |
| 0050b0c0 | `sub_50B0C0` | anonymous:no-strings | pure-helper |  |
| 0050b100 | `sub_50B100` | anonymous:no-strings | pure-helper | ->50b100,4315c0 |
| 0050b3b0 | `sub_50B3B0` | anonymous:no-strings | pure-helper | ->4b0360,50b370 |
| 0050c2d8 | `nullsub_47` | anonymous:no-strings | pure-helper | ->50b370,509ad0 |
| 0050c8d0 | `sub_50C8D0` | anonymous:no-strings | pure-helper | ->4315c0,509ad0 |
| 0050cc60 | `sub_50CC60` | library:stl | library | ->50ccb6,50ccb6 |
| 0050d090 | `sub_50D090` | anonymous:no-strings | pure-helper |  |
| 0050d0a0 | `sub_50D0A0` | anonymous:no-strings | pure-helper | ->50d0e0,411350 |
| 0050d0e0 | `sub_50D0E0` | anonymous:no-strings | pure-helper | ->4b5920 |
| 0050d170 | `sub_50D170` | anonymous:no-strings | pure-helper |  |
| 0050d180 | `sub_50D180` | anonymous:no-strings | pure-helper |  |
| 0050d1a0 | `sub_50D1A0` | anonymous:other-strings | ui-window | IAT:SendMessageA; ->50d281 |
| 0050d2a6 | `sub_50D2A6` | anonymous:other-strings | ui-window | IAT:SendMessageA,PathFindFileNameA; ->50d0a0,413550 |
| 0050d980 | `sub_50D980` | anonymous:no-strings | pure-helper | ->50d9c0,411350 |
| 0050d9c0 | `sub_50D9C0` | anonymous:no-strings | pure-helper | ->4b5920,50d0e0 |
| 0050dac0 | `sub_50DAC0` | anonymous:no-strings | pure-helper |  |
| 0050db20 | `sub_50DB20` | anonymous:no-strings | pure-helper | ->50d1a0,50d590 |
| 0050dd40 | `sub_50DD40` | product | ui-window | IAT:IsWindow; ->412da0,413740 |
| 0050ded0 | `sub_50DED0` | anonymous:other-strings | ui-window | IAT:SendMessageA,MessageBoxA; ->50dee9,413550 |
| 0050e8c1 | `sub_50E8C1` | anonymous:no-strings | pure-helper | ->413c90,50e912 |
| 0050e9d9 | `sub_50E9D9` | anonymous:no-strings | pure-helper | ->50d980 |
| 0050e9f0 | `sub_50E9F0` | anonymous:no-strings | pure-helper | ->4f3410 |
| 0050eb10 | `sub_50EB10` | anonymous:no-strings | pure-helper |  |
| 0050eb40 | `sub_50EB40` | anonymous:no-strings | pure-helper | IAT:InflateRect; ->50eb10,564a60 |
| 0050eed0 | `sub_50EED0` | anonymous:no-strings | pure-helper | IAT:ScreenToClient; ->50ebe0,50efac |
| 0050efd0 | `sub_50EFD0` | anonymous:no-strings | pure-helper | ->56cd30,4c16b0 |
| 0050f1d0 | `sub_50F1D0` | anonymous:no-strings | ui-window | IAT:LoadBitmapW,ImageList_AddMasked,SendMessageA; ->50f210,411350 |
| 0050f6a0 | `sub_50F6A0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->50f6d2,50f762 |
| 0050f7d0 | `sub_50F7D0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->50f7e5 |
| 0050f830 | `sub_50F830` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,CreateSolidBrush; ->50f97f,50f996 |
| 0050faf0 | `sub_50FAF0` | anonymous:no-strings | pure-helper |  |
| 0050fb00 | `sub_50FB00` | anonymous:no-strings | ui-window | IAT:IsWindow,GetWindowRect; ->569ca0,50fbdb |
| 0050fd10 | `sub_50FD10` | anonymous:no-strings | pure-helper | ->50fd6f,50fdb9 |
| 00510100 | `sub_510100` | anonymous:no-strings | ui-window | IAT:SendMessageA,IsWindow,IsRectEmpty; ->4bced0,411350 |
| 00510530 | `sub_510530` | anonymous:no-strings | pure-helper | ->468ea0,413420 |
| 005106a0 | `sub_5106A0` | anonymous:no-strings | pure-helper |  |
| 005106f0 | `sub_5106F0` | anonymous:no-strings | pure-helper |  |
| 00510db0 | `sub_510DB0` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA; ->510dd6,4b5210 |
| 005110b0 | `sub_5110B0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->5102a0,51113e |
| 00511160 | `sub_511160` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->51117d |
| 005111a0 | `sub_5111A0` | anonymous:no-strings | pure-helper | ->5111f3,564b90 |
| 00511230 | `sub_511230` | anonymous:other-strings | pure-helper | IAT:MessageBoxA; ->50fef0,5102a0 |
| 00511490 | `sub_511490` | anonymous:no-strings | ui-window | IAT:IsWindow,GetWindowRect,SendMessageA; ->4ce350,412da0 |
| 00511620 | `sub_511620` | anonymous:no-strings | pure-helper | ->50eb40 |
| 0051163d | `sub_51163D` | anonymous:no-strings | pure-helper | ->50f1d0 |
| 005116d0 | `sub_5116D0` | anonymous:no-strings | pure-helper | ->5117ee |
| 00511890 | `sub_511890` | anonymous:no-strings | pure-helper |  |
| 005118a0 | `sub_5118A0` | anonymous:no-strings | pure-helper |  |
| 005118d0 | `sub_5118D0` | anonymous:no-strings | pure-helper |  |
| 005118f0 | `sub_5118F0` | anonymous:other-strings | pure-helper | ->411350,4b0360 |
| 00511c10 | `sub_511C10` | anonymous:other-strings | pure-helper | ->5182d0,56cd30 |
| 00511e00 | `sub_511E00` | anonymous:no-strings | pure-helper | ->511ef0,411350 |
| 00511e40 | `sub_511E40` | anonymous:no-strings | pure-helper | ->517fc0 |
| 00511ef0 | `sub_511EF0` | anonymous:no-strings | pure-helper | ->574e70,517fc0 |
| 00511f60 | `sub_511F60` | product | ui-window | IAT:LoadCursorA,SetWindowLongA,SendMessageA; ->412e80,517fc0 |
| 00512c86 | `sub_512C86` | anonymous:no-strings | pure-helper | ->413c90,512ceb |
| 00512d00 | `sub_512D00` | anonymous:no-strings | pure-helper | ->4bc080,4bc080 |
| 00512dc0 | `sub_512DC0` | anonymous:other-strings | ui-window | IAT:KillTimer,IsWindow,GetWindowLongA; ->51c070,512e48 |
| 00514c0d | `sub_514C0D` | anonymous:other-strings | ui-window | IAT:IsWindow; ->413c90,5180b0 |
| 00515ec0 | `sub_515EC0` | anonymous:other-strings | pure-helper | ->412e80,516870 |
| 005167c3 | `sub_5167C3` | anonymous:no-strings | pure-helper | ->413c90,516827 |
| 00516858 | `nullsub_48` | anonymous:other-strings | pure-helper | ->413c90,4b0360 |
| 00516e46 | `sub_516E46` | anonymous:no-strings | pure-helper | ->413c90,412e80 |
| 0051778c | `sub_51778C` | anonymous:no-strings | ui-window | IAT:KillTimer,IsWindowVisible; ->413c90,4086c0 |
| 00517960 | `j_?OnDestroy@CWnd@@IAEXXZ` | named-other | ui-window | IAT:KillTimer,SetTimer,SendMessageA; ->427460,427b30 |
| 00518050 | `sub_518050` | anonymous:no-strings | pure-helper | ->518050 |
| 00518090 | `sub_518090` | anonymous:no-strings | pure-helper | ->5187d0,518240 |
| 00518240 | `sub_518240` | anonymous:no-strings | pure-helper | ->518240 |
| 005182d0 | `sub_5182D0` | anonymous:no-strings | pure-helper | ->41be60,5183cc |
| 00518820 | `sub_518820` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 00519530 | `sub_519530` | anonymous:no-strings | pure-helper | ->519c40,519f30 |
| 00519be0 | `sub_519BE0` | anonymous:no-strings | pure-helper |  |
| 00519c40 | `sub_519C40` | anonymous:no-strings | pure-helper |  |
| 00519c60 | `sub_519C60` | anonymous:no-strings | pure-helper | ->519d02,519d38 |
| 00519f30 | `sub_519F30` | library:stl | library | ->519f86,519f86 |
| 0051a2d0 | `sub_51A2D0` | library:stl | library | ->51a326,51a326 |
| 0051a6a0 | `sub_51A6A0` | anonymous:no-strings | pure-helper | ->51a6d6,51a6f1 |
| 0051a899 | `sub_51A899` | anonymous:no-strings | pure-helper | ->5118f0 |
| 0051a8a4 | `sub_51A8A4` | anonymous:no-strings | pure-helper | ->511e00 |
| 0051a8b0 | `nullsub_3` | anonymous:no-strings | pure-helper |  |
| 0051a8c0 | `sub_51A8C0` | anonymous:no-strings | pure-helper |  |
| 0051a8d0 | `unknown_libname_98` | anonymous:no-strings | pure-helper |  |
| 0051a8e0 | `sub_51A8E0` | anonymous:no-strings | pure-helper |  |
| 0051a8f0 | `?Abort@CHtmlStream@@UAEXXZ` | library:cpp-other | library |  |
| 0051a900 | `sub_51A900` | anonymous:no-strings | pure-helper | IAT:?DeleteImage@CxImage@@SAXPAV1@@Z; ->4b0360,51aa08 |
| 0051aa50 | `sub_51AA50` | anonymous:no-strings | pure-helper | ->51acd0 |
| 0051aab0 | `sub_51AAB0` | anonymous:no-strings | pure-helper | ->51acd0,51ab49 |
| 0051ad60 | `sub_51AD60` | anonymous:no-strings | pure-helper | IAT:?GetTypeIdFromName@CxImage@@SAIPBD@Z; ->4b0360,4136e0 |
| 0051af61 | `sub_51AF61` | anonymous:no-strings | pure-helper | IAT:?GetTypeIdFromName@CxImage@@SAIPBD@Z,??0CxMemFile@@QAE@PAEI@Z,?Open@CxMemFile@@QAE_NXZ; ->413c90,51b1c1 |
| 0051b202 | `sub_51B202` | anonymous:no-strings | pure-helper | IAT:??0CxMemFile@@QAE@PAEI@Z,?Open@CxMemFile@@QAE_NXZ,?Write@CxMemFile@@UAEIPBXII@Z; ->413c90,51b3c6 |
| 0051b480 | `sub_51B480` | anonymous:no-strings | pure-helper | IAT:?CreateImage@CxImage@@SAPAV1@XZ,?CreateFromArray@CxImage@@QAE_NPAEIIII_N@Z,?DeleteImage@CxImage@@SAXPAV1@@Z; ->51b9f0,42b260 |
| 0051b9f0 | `sub_51B9F0` | anonymous:other-strings | pure-helper | IAT:??0CxMemFile@@QAE@PAEI@Z,?Open@CxMemFile@@QAE_NXZ,?Size@CxMemFile@@UAEHXZ; ->412e80,51bad5 |
| 0051be10 | `sub_51BE10` | anonymous:no-strings | pure-helper | ->413c90 |
| 0051bf20 | `sub_51BF20` | anonymous:no-strings | pure-helper |  |
| 0051bf30 | `sub_51BF30` | anonymous:no-strings | ui-window | IAT:?DeleteImage@CxImage@@SAXPAV1@@Z,KillTimer,InvalidateRect; ->42b260,51aa50 |
| 0051ca10 | `sub_51CA10` | anonymous:no-strings | pure-helper | IAT:CreatePopupMenu,GetCursorPos |
| 0051cb40 | `sub_51CB40` | anonymous:no-strings | ui-window|clipboard | IAT:OpenClipboard,EmptyClipboard,?CopyToHandle@CxImage@@QAEPAXXZ; ->51cb9f,51cb9f |
| 0051d1bc | `sub_51D1BC` | anonymous:other-strings | pure-helper | IAT:LoadAcceleratorsA,CopyAcceleratorTableA,MapVirtualKeyA; ->413c90,4136e0 |
| 0051da10 | `nullsub_51` | anonymous:no-strings | pure-helper | ->413c90,413c90 |
| 0051db20 | `sub_51DB20` | anonymous:no-strings | pure-helper |  |
| 0051db90 | `sub_51DB90` | anonymous:no-strings | pure-helper |  |
| 0051dba0 | `sub_51DBA0` | anonymous:no-strings | pure-helper | ->51dbe0,411350 |
| 0051dbe0 | `sub_51DBE0` | anonymous:no-strings | ui-window | IAT:GetClientRect,IsWindow,SendMessageA; ->566690,566690 |
| 0051f160 | `sub_51F160` | anonymous:no-strings | pure-helper |  |
| 0051f230 | `sub_51F230` | anonymous:no-strings | pure-helper | ->51f2f0,51f2ad |
| 0051f2f0 | `sub_51F2F0` | anonymous:no-strings | pure-helper |  |
| 0051f360 | `sub_51F360` | anonymous:no-strings | pure-helper |  |
| 0051f370 | `sub_51F370` | anonymous:no-strings | pure-helper | ->411350 |
| 0051f3c0 | `sub_51F3C0` | anonymous:other-strings | ui-window | IAT:LoadCursorA,GetClientRect,IsRectEmpty; ->412e80,51f5c9 |
| 0051f6f0 | `sub_51F6F0` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar; ->4301d0 |
| 0051f7a0 | `sub_51F7A0` | anonymous:no-strings | pure-helper | IAT:WideCharToMultiByte; ->413550,51f7a0 |
| 0051fa30 | `sub_51FA30` | anonymous:no-strings | pure-helper |  |
| 0051fa40 | `sub_51FA40` | anonymous:no-strings | pure-helper | ->56cd30,521be0 |
| 0051fc20 | `sub_51FC20` | anonymous:no-strings | pure-helper | ->51fc60,411350 |
| 0051fde0 | `sub_51FDE0` | anonymous:other-strings | ui-window | IAT:GetParent,IsWindow; ->413550,449310 |
| 00520310 | `sub_520310` | anonymous:other-strings | ui-window | IAT:IsWindow,CommDlgExtendedError; ->520349,5203be |
| 00521530 | `sub_521530` | anonymous:no-strings | ui-window | IAT:RedrawWindow,PostMessageA; ->521554,52159a |
| 00521700 | `sub_521700` | anonymous:other-strings | ui-window | IAT:PostMessageA,MessageBoxA; ->521530,521a10 |
| 00521bd0 | `sub_521BD0` | anonymous:no-strings | pure-helper |  |
| 00521be0 | `sub_521BE0` | anonymous:no-strings | pure-helper | ->521d40,521e00 |
| 00521c90 | `sub_521C90` | anonymous:no-strings | pure-helper | ->453c00,453d50 |
| 00521e00 | `sub_521E00` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00522099 | `sub_522099` | anonymous:no-strings | pure-helper | ->51fc20 |
| 005220b0 | `sub_5220B0` | anonymous:no-strings | pure-helper | ->4b5210,411350 |
| 00522140 | `sub_522140` | anonymous:other-strings | pure-helper | ->522160,4afff0 |
| 00522460 | `sub_522460` | anonymous:other-strings | pure-helper | IAT:GetVolumeInformationA,GetVersion; ->413c90,413c90 |
| 00522cb4 | `sub_522CB4` | anonymous:other-strings | pure-helper | IAT:??0CxImage@@QAE@I@Z,?Destroy@CxImage@@QAE_NXZ,FindResourceA; ->413c90,522f90 |
| 00522fb0 | `sub_522FB0` | anonymous:no-strings | pure-helper |  |
| 00522fc0 | `sub_522FC0` | anonymous:no-strings | pure-helper |  |
| 00522fd0 | `sub_522FD0` | anonymous:other-strings | pure-helper | ->522460,4c16b0 |
| 00524580 | `sub_524580` | anonymous:no-strings | pure-helper | ->524970,411350 |
| 00524640 | `sub_524640` | anonymous:other-strings | ui-window|sync-thread | IAT:EqualRect,GetWindowRect,SetTimer; ->4a8510,4868f0 |
| 00526db0 | `sub_526DB0` | product | pure-helper | IAT:LoadMenuW,GetSubMenu,GetCursorPos; ->4136e0,4f0a90 |
| 00526f60 | `sub_526F60` | anonymous:no-strings | pure-helper | ->526fa4,526fa4 |
| 00526fe0 | `sub_526FE0` | anonymous:no-strings | pure-helper | ->5270c2,5270c2 |
| 005274c0 | `sub_5274C0` | anonymous:other-strings | ui-window | IAT:GetMenu,IsWindow; ->52795a,5276b1 |
| 00527e00 | `sub_527E00` | anonymous:no-strings | ui-window | IAT:IsWindow,RedrawWindow,GetTickCount; ->527990,528660 |
| 005284c0 | `sub_5284C0` | anonymous:no-strings | pure-helper |  |
| 00528560 | `sub_528560` | anonymous:other-strings | pure-helper | IAT:LoadIconW; ->528dc0,528dc0 |
| 00528640 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z_4` | library:cpp-other | library | IAT:GetClientRect,EnterCriticalSection,LeaveCriticalSection; ->528660,53dff0 |
| 00528770 | `sub_528770` | anonymous:other-strings | pure-helper | IAT:AdjustWindowRectEx; ->528d70,5447f0 |
| 00528ea0 | `sub_528EA0` | anonymous:no-strings | pure-helper | ->51df70,528660 |
| 00528f60 | `sub_528F60` | anonymous:no-strings | pure-helper | ->5290a0,5290a0 |
| 005290a0 | `sub_5290A0` | anonymous:no-strings | ui-window | IAT:KillTimer,IsWindow; ->528fa0,528fa0 |
| 005293a0 | `sub_5293A0` | anonymous:no-strings | pure-helper | ->4e7f30,473720 |
| 00529648 | `sub_529648` | anonymous:no-strings | pure-helper | ->529655,529673 |
| 00529f80 | `sub_529F80` | anonymous:other-strings | network|ui-window|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,DeleteTimerQueueTimer; ->529fbb,4acfa0 |
| 0052aa90 | `sub_52AA90` | anonymous:no-strings | ui-window | IAT:IsWindow,IsWindowVisible; ->52aab6,52ab6d |
| 0052af20 | `sub_52AF20` | anonymous:no-strings | pure-helper |  |
| 0052af50 | `sub_52AF50` | anonymous:no-strings | pure-helper | ->52af80,52af80 |
| 0052afc0 | `sub_52AFC0` | anonymous:no-strings | pure-helper | ->4e7f30,4e7f30 |
| 0052b020 | `sub_52B020` | anonymous:other-strings | ui-window | IAT:KillTimer,IsWindow; ->468ea0,531a80 |
| 0052bf24 | `nullsub_54` | anonymous:other-strings | ui-window | IAT:IsWindow,KillTimer,DeleteTimerQueueTimer; ->52bfcc,52bfcc |
| 0052c3c0 | `sub_52C3C0` | anonymous:other-strings | ui-window | IAT:IsWindow,PostMessageA,KillTimer; ->4821f0,452840 |
| 0052cdd0 | `sub_52CDD0` | anonymous:no-strings | ui-window | IAT:IsWindow,IsWindowVisible,SetTimer; ->530da0,52cec9 |
| 0052d61f | `sub_52D61F` | anonymous:no-strings | ui-window | IAT:IsWindow,SetTimer; ->413c90,4b5210 |
| 0052e040 | `sub_52E040` | anonymous:no-strings | ui-window | IAT:GetTickCount,SetTimer; ->489f30,4864e0 |
| 0052e120 | `sub_52E120` | product | pure-helper | ->4b5b00,4b5d30 |
| 0052e190 | `sub_52E190` | anonymous:no-strings | ui-window | IAT:IsWindow; ->510e00 |
| 0052e1c0 | `sub_52E1C0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->510e00 |
| 0052e1f0 | `sub_52E1F0` | anonymous:no-strings | ui-window | IAT:SetTimer; ->52aa90,536d90 |
| 0052e2d0 | `sub_52E2D0` | anonymous:no-strings | ui-window | IAT:SetTimer; ->52aa90,53dcb0 |
| 0052e3b0 | `sub_52E3B0` | anonymous:other-strings | ui-window | IAT:SetTimer,StrCmpNIA,GetTickCount; ->52aa90,52e3ee |
| 0052ec30 | `sub_52EC30` | anonymous:no-strings | pure-helper | ->52eca0 |
| 0052ec60 | `sub_52EC60` | anonymous:other-strings | ui-window | IAT:SetTimer; ->52eca0,53da90 |
| 0052f360 | `sub_52F360` | anonymous:no-strings | pure-helper | ->52f3d0 |
| 0052f390 | `sub_52F390` | anonymous:no-strings | pure-helper | ->52f3d0 |
| 0052f3d0 | `sub_52F3D0` | anonymous:no-strings | ui-window | IAT:SetTimer; ->53da90,52aa90 |
| 0052f630 | `sub_52F630` | anonymous:no-strings | ui-window | IAT:SetTimer; ->53da90,52aa90 |
| 0052fa30 | `sub_52FA30` | anonymous:no-strings | ui-window | IAT:SetTimer; ->53da90,52aa90 |
| 0052fc20 | `sub_52FC20` | anonymous:no-strings | ui-window | IAT:SetTimer; ->53da90,52aa90 |
| 00530240 | `sub_530240` | anonymous:no-strings | pure-helper |  |
| 005302c0 | `sub_5302C0` | anonymous:no-strings | ui-window | IAT:SetTimer; ->530240 |
| 00530300 | `sub_530300` | anonymous:no-strings | ui-window | IAT:KillTimer; ->530240 |
| 00530330 | `sub_530330` | product | ui-window | IAT:IsWindow; ->468ea0,5309c0 |
| 00530b84 | `nullsub_55` | anonymous:no-strings | pure-helper | ->413c90,41d570 |
| 00530d60 | `sub_530D60` | anonymous:no-strings | pure-helper |  |
| 00530da0 | `sub_530DA0` | anonymous:no-strings | ui-window | IAT:PostMessageA; ->4afff0,528fa0 |
| 00530ff0 | `sub_530FF0` | anonymous:no-strings | ui-window | IAT:KillTimer,GetCapture,IsWindow; ->531170,503d40 |
| 00531a10 | `sub_531A10` | anonymous:other-strings | pure-helper | ->531a59,531a59 |
| 00531c99 | `sub_531C99` | anonymous:other-strings | pure-helper | ->413c90,4411a0 |
| 00534900 | `sub_534900` | product | ui-window | IAT:IsWindow; ->412da0,5349a7 |
| 00534b60 | `sub_534B60` | product | ui-window | IAT:IsWindow,RedrawWindow,PostMessageA; ->412da0,534c16 |
| 00534da0 | `sub_534DA0` | anonymous:other-strings | pure-helper | ->534df7,534df7 |
| 00535640 | `sub_535640` | anonymous:other-strings | pure-helper | ->535695,567af0 |
| 00535b1d | `sub_535B1D` | anonymous:no-strings | pure-helper | ->413c90,567cc0 |
| 00535fb0 | `sub_535FB0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->535fc5,536010 |
| 0053614c | `nullsub_58` | anonymous:no-strings | pure-helper | ->413c90,53618a |
| 00536680 | `sub_536680` | anonymous:no-strings | pure-helper | ->536739,536739 |
| 00536800 | `sub_536800` | anonymous:other-strings | ui-window | IAT:IsWindow,IsWindowVisible,MessageBoxA; ->530da0,52aae0 |
| 00536d90 | `sub_536D90` | product | ui-window | IAT:SetTimer,IsWindowVisible,SendMessageA; ->530240,530240 |
| 005376d0 | `sub_5376D0` | anonymous:other-strings | clipboard | IAT:OpenClipboard,EmptyClipboard,GlobalAlloc; ->412e80,5377be |
| 00539050 | `sub_539050` | anonymous:no-strings | pure-helper | ->412da0,5390bb |
| 005390f0 | `sub_5390F0` | anonymous:other-strings | pure-helper | ->412da0,539164 |
| 005391f0 | `sub_5391F0` | anonymous:other-strings | pure-helper | ->412da0,539267 |
| 005392f0 | `sub_5392F0` | anonymous:other-strings | pure-helper | ->412da0,539364 |
| 005393f0 | `sub_5393F0` | anonymous:other-strings | pure-helper | ->412da0,539464 |
| 005394f0 | `sub_5394F0` | anonymous:other-strings | pure-helper | ->412da0,539564 |
| 005395f0 | `sub_5395F0` | anonymous:no-strings | pure-helper | ->412da0,53965b |
| 00539690 | `sub_539690` | anonymous:other-strings | ui-window|sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,IsWindow; ->412da0,5396fb |
| 00539a80 | `sub_539A80` | anonymous:other-strings | pure-helper | ->412da0,539aeb |
| 00539b60 | `sub_539B60` | anonymous:no-strings | pure-helper | ->412da0,539bcb |
| 00539cc0 | `sub_539CC0` | anonymous:other-strings | pure-helper | ->56cd30,539db0 |
| 00539db0 | `sub_539DB0` | product | pure-helper | ->415310,4b5920 |
| 00539ff0 | `sub_539FF0` | product | pure-helper | IAT:MessageBoxA; ->4bfb90,459fe0 |
| 0053b5d0 | `sub_53B5D0` | anonymous:other-strings | pure-helper | ->5419b0,467800 |
| 0053b892 | `sub_53B892` | anonymous:no-strings | pure-helper | ->413c90,449810 |
| 0053bb20 | `sub_53BB20` | product | ui-window | IAT:IsWindow,SendMessageA,KillTimer; ->53bbaf,450140 |
| 0053c4b0 | `sub_53C4B0` | anonymous:other-strings | ui-window | IAT:SetTimer,KillTimer,IsWindow; ->567cc0,53c544 |
| 0053ce40 | `sub_53CE40` | product | ui-window | IAT:KillTimer,IsWindow,GetTickCount; ->486c00,53ceec |
| 0053da90 | `sub_53DA90` | anonymous:no-strings | ui-window | IAT:GetTickCount,GetCurrentProcess,GetProcessMemoryInfo; ->53ce40,53db9d |
| 0053dc30 | `sub_53DC30` | anonymous:no-strings | ui-window | IAT:IsWindow,IsWindowVisible |
| 0053dcb0 | `sub_53DCB0` | anonymous:no-strings | ui-window | IAT:IsWindow,IsWindowVisible; ->4c15f0,53dd15 |
| 0053dff0 | `sub_53DFF0` | anonymous:no-strings | ui-window | IAT:IsWindow,IsWindowVisible; ->530240,530240 |
| 0053e180 | `sub_53E180` | anonymous:no-strings | ui-window | IAT:KillTimer,SetTimer |
| 0053e1e0 | `sub_53E1E0` | anonymous:no-strings | pure-helper | ->473690,53e23c |
| 0053e270 | `sub_53E270` | anonymous:no-strings | pure-helper | IAT:GetTickCount; ->4e9390,4e9390 |
| 0053e450 | `sub_53E450` | anonymous:no-strings | pure-helper | IAT:GetAsyncKeyState,GetFocus; ->53e4d8,53e542 |
| 0053e6e0 | `sub_53E6E0` | anonymous:no-strings | sync-thread | IAT:EnterCriticalSection,LeaveCriticalSection,RedrawWindow; ->45f5c0,528660 |
| 0053e790 | `sub_53E790` | anonymous:no-strings | ui-window | IAT:KillTimer,IsWindow; ->52aae0,53ddc0 |
| 0053e920 | `sub_53E920` | anonymous:other-strings | pure-helper | IAT:GetTempPathA,GetTempFileNameA; ->413740,500b40 |
| 0053eaf0 | `sub_53EAF0` | anonymous:other-strings | pure-helper | IAT:ShellExecuteExA; ->53eb21,53eb21 |
| 0053ed70 | `unknown_libname_99` | anonymous:no-strings | pure-helper | ->53eaf0,53eb80 |
| 0053eda0 | `sub_53EDA0` | product | ui-window | IAT:IsWindow,IsWindowVisible; ->53edf4,53edf4 |
| 0053f6d0 | `sub_53F6D0` | product | ui-window | IAT:IsWindow,AppendMenuA,CheckMenuItem; ->5486e0,549560 |
| 00540830 | `sub_540830` | anonymous:no-strings | pure-helper |  |
| 00540840 | `sub_540840` | anonymous:no-strings | pure-helper |  |
| 00540860 | `sub_540860` | anonymous:no-strings | pure-helper |  |
| 00540880 | `sub_540880` | anonymous:no-strings | pure-helper |  |
| 005408a0 | `sub_5408A0` | anonymous:no-strings | pure-helper |  |
| 005408b0 | `sub_5408B0` | anonymous:no-strings | pure-helper |  |
| 005408c0 | `sub_5408C0` | anonymous:no-strings | pure-helper |  |
| 005408d0 | `sub_5408D0` | anonymous:no-strings | pure-helper |  |
| 005408f0 | `sub_5408F0` | anonymous:other-strings | pure-helper | ->568960,50f210 |
| 00540a60 | `sub_540A60` | anonymous:other-strings | pure-helper | ->50d0e0,4faeb0 |
| 00540b50 | `sub_540B50` | anonymous:other-strings | pure-helper | ->56cd30,4e0b80 |
| 00540df0 | `sub_540DF0` | anonymous:no-strings | pure-helper | ->540e28,413420 |
| 00540e90 | `sub_540E90` | anonymous:other-strings | pure-helper | ->42b260,50d0e0 |
| 00540ef0 | `sub_540EF0` | anonymous:other-strings | pure-helper | ->42b260,50d0e0 |
| 00540f50 | `sub_540F50` | anonymous:other-strings | pure-helper | ->42b260,50d0e0 |
| 00540fb0 | `sub_540FB0` | anonymous:no-strings | pure-helper | ->42b260,50d0e0 |
| 00541010 | `sub_541010` | anonymous:other-strings | pure-helper | ->42b260,50d0e0 |
| 005410c0 | `sub_5410C0` | anonymous:no-strings | pure-helper | ->5410e5,4c16d0 |
| 005411f0 | `sub_5411F0` | anonymous:other-strings | pure-helper | ->568960,411350 |
| 00541260 | `sub_541260` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 005412e0 | `sub_5412E0` | anonymous:other-strings | pure-helper | ->4f9130,411350 |
| 00541350 | `sub_541350` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 005413d0 | `sub_5413D0` | anonymous:no-strings | pure-helper | ->4cfea0,411350 |
| 00541440 | `sub_541440` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 005414c0 | `sub_5414C0` | anonymous:no-strings | pure-helper | ->540a60,411350 |
| 00541500 | `sub_541500` | anonymous:no-strings | pure-helper | ->4faeb0,411350 |
| 00541570 | `sub_541570` | anonymous:no-strings | pure-helper | ->50d9c0,411350 |
| 005415e0 | `sub_5415E0` | anonymous:other-strings | pure-helper | ->4e2500,411350 |
| 00541650 | `sub_541650` | anonymous:no-strings | pure-helper | ->4e0b80,411350 |
| 005416c0 | `sub_5416C0` | anonymous:no-strings | pure-helper | ->4dec90,411350 |
| 00541730 | `sub_541730` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 005417b0 | `sub_5417B0` | anonymous:no-strings | pure-helper | ->540e90,411350 |
| 005417f0 | `sub_5417F0` | anonymous:no-strings | pure-helper | ->540ef0,411350 |
| 00541830 | `sub_541830` | anonymous:no-strings | pure-helper | ->540f50,411350 |
| 00541870 | `sub_541870` | anonymous:no-strings | pure-helper | ->540fb0,411350 |
| 005418b0 | `sub_5418B0` | anonymous:no-strings | pure-helper | ->541010,411350 |
| 005418f0 | `sub_5418F0` | anonymous:no-strings | pure-helper | ->50d0e0,411350 |
| 00541970 | `sub_541970` | anonymous:no-strings | pure-helper | ->541970 |
| 005419b0 | `sub_5419B0` | anonymous:no-strings | pure-helper | ->44fd90,467d60 |
| 00541ad0 | `sub_541AD0` | anonymous:no-strings | pure-helper | ->4aadd0 |
| 00541b70 | `sub_541B70` | anonymous:no-strings | pure-helper |  |
| 00541b90 | `sub_541B90` | anonymous:no-strings | pure-helper |  |
| 00541ba0 | `sub_541BA0` | anonymous:no-strings | pure-helper |  |
| 00541bb0 | `sub_541BB0` | anonymous:no-strings | pure-helper |  |
| 00541bc0 | `sub_541BC0` | anonymous:no-strings | pure-helper |  |
| 00541bd0 | `sub_541BD0` | anonymous:no-strings | pure-helper |  |
| 00541be0 | `sub_541BE0` | anonymous:no-strings | pure-helper |  |
| 00541bf0 | `sub_541BF0` | anonymous:no-strings | pure-helper |  |
| 00541c00 | `sub_541C00` | anonymous:no-strings | pure-helper |  |
| 00541c10 | `sub_541C10` | anonymous:no-strings | pure-helper |  |
| 00541c20 | `sub_541C20` | anonymous:no-strings | pure-helper |  |
| 00541c30 | `sub_541C30` | anonymous:no-strings | pure-helper |  |
| 00541c40 | `sub_541C40` | anonymous:no-strings | pure-helper | ->542eb0,4b5210 |
| 0054274c | `sub_54274C` | anonymous:no-strings | pure-helper | ->54276b,5427a5 |
| 00542eb0 | `sub_542EB0` | anonymous:no-strings | pure-helper | ->542ffb,542f53 |
| 00543020 | `sub_543020` | anonymous:no-strings | pure-helper | ->543080,451d10 |
| 00543610 | `sub_543610` | anonymous:no-strings | ui-window | IAT:GetClientRect; ->467d60,476a00 |
| 00543a40 | `sub_543A40` | anonymous:no-strings | pure-helper | ->413420,413420 |
| 00543af0 | `sub_543AF0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00543b70 | `sub_543B70` | anonymous:no-strings | pure-helper |  |
| 00543b80 | `sub_543B80` | anonymous:no-strings | pure-helper |  |
| 00543ba0 | `sub_543BA0` | anonymous:no-strings | pure-helper |  |
| 00543bc0 | `sub_543BC0` | anonymous:no-strings | pure-helper | ->544180,5441c0 |
| 005440f0 | `sub_5440F0` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 00544180 | `sub_544180` | anonymous:no-strings | pure-helper |  |
| 005441a0 | `sub_5441A0` | anonymous:no-strings | pure-helper |  |
| 005441c0 | `sub_5441C0` | library:stl | library | ->544216,544216 |
| 005446c1 | `sub_5446C1` | anonymous:no-strings | pure-helper | ->541350 |
| 005446cc | `sub_5446CC` | anonymous:no-strings | pure-helper | ->541730 |
| 005446d7 | `sub_5446D7` | anonymous:no-strings | pure-helper | ->541870 |
| 005446e2 | `sub_5446E2` | anonymous:no-strings | pure-helper | ->5418f0 |
| 005446ed | `sub_5446ED` | anonymous:no-strings | pure-helper | ->541570 |
| 005446f8 | `sub_5446F8` | anonymous:no-strings | pure-helper | ->5416c0 |
| 00544703 | `sub_544703` | anonymous:no-strings | pure-helper | ->541440 |
| 0054470e | `sub_54470E` | anonymous:no-strings | pure-helper | ->541500 |
| 00544719 | `sub_544719` | anonymous:no-strings | pure-helper | ->5413d0 |
| 00544724 | `sub_544724` | anonymous:no-strings | pure-helper | ->541830 |
| 0054472f | `sub_54472F` | anonymous:no-strings | pure-helper | ->5417f0 |
| 0054473a | `sub_54473A` | anonymous:no-strings | pure-helper | ->5417b0 |
| 00544745 | `sub_544745` | anonymous:no-strings | pure-helper | ->5412e0 |
| 00544750 | `sub_544750` | anonymous:no-strings | pure-helper | ->5414c0 |
| 0054475b | `sub_54475B` | anonymous:no-strings | pure-helper | ->5415e0 |
| 00544766 | `sub_544766` | anonymous:no-strings | pure-helper | ->524580 |
| 00544771 | `sub_544771` | anonymous:no-strings | pure-helper | ->5411f0 |
| 0054477c | `sub_54477C` | anonymous:no-strings | pure-helper | ->5418b0 |
| 00544787 | `sub_544787` | anonymous:no-strings | pure-helper | ->541260 |
| 00544792 | `sub_544792` | anonymous:no-strings | pure-helper | ->541650 |
| 005447c0 | `sub_5447C0` | anonymous:no-strings | pure-helper | IAT:IsChild |
| 00544850 | `sub_544850` | anonymous:no-strings | pure-helper | ->544f10,411350 |
| 00544ef7 | `sub_544EF7` | anonymous:no-strings | pure-helper |  |
| 00544fa0 | `sub_544FA0` | anonymous:no-strings | pure-helper |  |
| 00544ff0 | `sub_544FF0` | anonymous:no-strings | pure-helper |  |
| 00545020 | `sub_545020` | anonymous:no-strings | pure-helper | ->411350 |
| 005450c0 | `sub_5450C0` | anonymous:no-strings | pure-helper | IAT:GetFocus |
| 00545140 | `sub_545140` | anonymous:no-strings | pure-helper | ->54518f |
| 005451d0 | `sub_5451D0` | anonymous:no-strings | pure-helper |  |
| 005451e0 | `sub_5451E0` | anonymous:no-strings | pure-helper |  |
| 00545240 | `sub_545240` | anonymous:no-strings | pure-helper |  |
| 00545290 | `sub_545290` | anonymous:no-strings | pure-helper |  |
| 005452e0 | `sub_5452E0` | anonymous:no-strings | pure-helper | ->5494b0,549ba0 |
| 005454b0 | `sub_5454B0` | anonymous:no-strings | pure-helper | ->5248d0,411350 |
| 005454f0 | `sub_5454F0` | anonymous:no-strings | ui-window | IAT:IsWindow |
| 00545530 | `sub_545530` | anonymous:other-strings | pure-helper | ->545550,4afff0 |
| 00545640 | `sub_545640` | anonymous:other-strings | pure-helper | ->56cd30,4b0360 |
| 00545850 | `sub_545850` | anonymous:no-strings | pure-helper | ->52de80,411350 |
| 00545890 | `sub_545890` | anonymous:no-strings | pure-helper | ->411350 |
| 005458d0 | `sub_5458D0` | anonymous:no-strings | pure-helper | ->411350 |
| 00545910 | `sub_545910` | anonymous:no-strings | pure-helper | IAT:PathFileExistsA |
| 00545930 | `sub_545930` | anonymous:other-strings | file-io|ui-window | IAT:CreateFileA,CloseHandle,SendMessageA; ->413550,4860b0 |
| 00546780 | `sub_546780` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 00546860 | `sub_546860` | anonymous:no-strings | ui-window | IAT:SendMessageA,InvalidateRect; ->5469c2,546780 |
| 00546ab0 | `sub_546AB0` | anonymous:other-strings | ui-window | IAT:IsWindow,PostMessageA,SetTimer; ->56d1e0,548960 |
| 00546e20 | `sub_546E20` | anonymous:no-strings | pure-helper |  |
| 00546e40 | `sub_546E40` | anonymous:no-strings | pure-helper | ->411350 |
| 00546e78 | `sub_546E78` | anonymous:no-strings | pure-helper | ->545850 |
| 00546e90 | `sub_546E90` | anonymous:other-strings | ui-window | IAT:SendMessageA,InvalidateRect; ->5479b0,5477a0 |
| 00547dd0 | `sub_547DD0` | anonymous:other-strings | pure-helper | ->4afff0,413c90 |
| 00547e70 | `sub_547E70` | anonymous:no-strings | ui-window|gdi-draw | IAT:LoadCursorA,SetCursor,GetParent; ->547f61 |
| 00548020 | `sub_548020` | anonymous:no-strings | pure-helper |  |
| 00548030 | `sub_548030` | anonymous:no-strings | pure-helper |  |
| 00548040 | `sub_548040` | anonymous:no-strings | pure-helper |  |
| 00548050 | `sub_548050` | anonymous:other-strings | ui-window | IAT:GetCursorPos,CreatePopupMenu,AppendMenuA; ->4b0360,5481d6 |
| 005485c0 | `sub_5485C0` | anonymous:other-strings | pure-helper | ->5485e0,4afff0 |
| 005486c0 | `sub_5486C0` | anonymous:other-strings | pure-helper | ->5486e0,4afff0 |
| 00548860 | `sub_548860` | anonymous:other-strings | pure-helper | ->548880,4afff0 |
| 00548960 | `sub_548960` | anonymous:other-strings | ui-window | IAT:IsWindow,GetParent; ->5489cc,548a57 |
| 00548c40 | `sub_548C40` | anonymous:no-strings | ui-window|gdi-draw | IAT:GetParent,SendMessageA,GetClientRect; ->548cbc,548cfa |
| 00548e80 | `sub_548E80` | anonymous:other-strings | ui-window | IAT:InvalidateRect; ->548f18 |
| 00548f40 | `sub_548F40` | anonymous:no-strings | pure-helper | ->411350,548fd0 |
| 00549070 | `sub_549070` | anonymous:no-strings | pure-helper | IAT:SetRect; ->54916c,54916c |
| 00549440 | `sub_549440` | anonymous:no-strings | pure-helper |  |
| 00549470 | `?eof@?$_WChar_traits@_W@std@@SAGXZ` | library:std | library |  |
| 005494b0 | `sub_5494B0` | anonymous:no-strings | pure-helper | ->4c16b0 |
| 00549550 | `sub_549550` | anonymous:no-strings | pure-helper |  |
| 00549560 | `sub_549560` | anonymous:no-strings | pure-helper | IAT:RedrawWindow; ->560cd0,4f3410 |
| 00549680 | `sub_549680` | anonymous:no-strings | pure-helper | ->412da0,413740 |
| 00549980 | `?OnAfterChangeRect@CMFCRibbonEdit@@UAEXPAVCDC@@@Z` | library:mfc | library | IAT:IsWindow,GetClientRect,IsRectEmpty; ->5499a0,5499df |
| 00549ba0 | `sub_549BA0` | anonymous:no-strings | pure-helper | ->549bce,4c16d0 |
| 00549e50 | `sub_549E50` | anonymous:no-strings | pure-helper | ->413c90 |
| 00549ed0 | `sub_549ED0` | anonymous:other-strings | pure-helper | ->4afff0,413c90 |
| 00549f60 | `sub_549F60` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA |
| 00549fd0 | `sub_549FD0` | anonymous:no-strings | pure-helper |  |
| 0054a2b0 | `sub_54A2B0` | anonymous:no-strings | pure-helper | ->54a3a0,411350 |
| 0054a390 | `nullsub_60` | anonymous:no-strings | ui-window | IAT:IsWindow,LoadCursorA; ->415310,54a2f0 |
| 0054a600 | `sub_54A600` | anonymous:no-strings | ui-window | IAT:IsWindow,SetTimer,KillTimer; ->503d40,54a657 |
| 0054a710 | `sub_54A710` | anonymous:no-strings | ui-window | IAT:IsWindow,KillTimer; ->54c3a0 |
| 0054a770 | `sub_54A770` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA,GetStockObject; ->54a77f,4f7430 |
| 0054acf0 | `sub_54ACF0` | product | pure-helper | ->4b5b00,4b5b90 |
| 0054b060 | `sub_54B060` | anonymous:other-strings | ui-window | IAT:IsWindow,KillTimer,SendMessageA; ->4d3c50,4d4580 |
| 0054b370 | `sub_54B370` | anonymous:other-strings | pure-helper | ->54b3db,54b44a |
| 0054b6c0 | `sub_54B6C0` | product | pure-helper | ->54b960,54bac0 |
| 0054b960 | `sub_54B960` | product | pure-helper | ->4b0360,54ee10 |
| 0054be40 | `sub_54BE40` | anonymous:no-strings | pure-helper | ->4afdc0,4afdc0 |
| 0054c0f0 | `sub_54C0F0` | anonymous:no-strings | pure-helper | ->4136e0,54c1ae |
| 0054c3a0 | `sub_54C3A0` | anonymous:no-strings | pure-helper | ->54c0f0,549e50 |
| 0054c480 | `sub_54C480` | anonymous:no-strings | ui-window | IAT:IsWindow; ->54ca50,54c730 |
| 0054c570 | `sub_54C570` | anonymous:other-strings | ui-window | IAT:IsWindow,SendMessageA; ->54e7e0,54c480 |
| 0054cf50 | `sub_54CF50` | anonymous:no-strings | pure-helper | ->54d0a0,54d03b |
| 0054d0a0 | `sub_54D0A0` | product | ui-window | IAT:IsWindow,SendMessageA,IsWindowVisible; ->54d17a,54d1bd |
| 0054e2f0 | `sub_54E2F0` | product | ui-window | IAT:IsWindow,SendMessageA; ->54e538,54e538 |
| 0054ee10 | `sub_54EE10` | anonymous:no-strings | pure-helper | ->54f030,54f280 |
| 0054ef00 | `sub_54EF00` | anonymous:no-strings | pure-helper | ->54f170,54fd50 |
| 0054efb0 | `sub_54EFB0` | anonymous:no-strings | pure-helper | ->54ff40,412660 |
| 0054f0f0 | `sub_54F0F0` | anonymous:no-strings | pure-helper | ->54f4f0,412660 |
| 0054f230 | `sub_54F230` | anonymous:no-strings | pure-helper | ->54ff40 |
| 0054f260 | `sub_54F260` | anonymous:no-strings | pure-helper | ->54f4f0 |
| 0054f280 | `sub_54F280` | anonymous:no-strings | pure-helper | ->550410,54f393 |
| 0054f540 | `sub_54F540` | anonymous:no-strings | pure-helper | ->54f4f0 |
| 0054f5d0 | `sub_54F5D0` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 0054fd50 | `sub_54FD50` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 0054fe10 | `sub_54FE10` | anonymous:no-strings | pure-helper | ->550080,4b0360 |
| 00550410 | `sub_550410` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 005505b4 | `sub_5505B4` | anonymous:no-strings | pure-helper | ->54a2b0 |
| 005505c0 | `sub_5505C0` | anonymous:no-strings | pure-helper |  |
| 005505d0 | `sub_5505D0` | anonymous:other-strings | pure-helper | ->413c90,4afff0 |
| 005509f0 | `sub_5509F0` | anonymous:no-strings | ui-window | IAT:IsWindow,SendMessageA; ->552b30,411350 |
| 00550ab0 | `sub_550AB0` | anonymous:other-strings | ui-window | IAT:IsWindow,SendMessageA; ->550af7,552b30 |
| 00551ab0 | `sub_551AB0` | anonymous:other-strings | ui-window | IAT:IsWindow,?GetHeight@CxImage@@QBEIXZ,?GetWidth@CxImage@@QBEIXZ; ->551abf,551b33 |
| 00551ff0 | `sub_551FF0` | anonymous:no-strings | pure-helper | ->552780 |
| 00551ff8 | `sub_551FF8` | anonymous:no-strings | pure-helper | ->550ab0 |
| 00552000 | `sub_552000` | anonymous:no-strings | pure-helper |  |
| 00552010 | `sub_552010` | anonymous:no-strings | pure-helper |  |
| 00552020 | `sub_552020` | anonymous:no-strings | pure-helper | ->411350 |
| 00552060 | `sub_552060` | anonymous:no-strings | ui-window | IAT:IsWindow,ShowScrollBar,GetParent; ->5505c0,5520a5 |
| 00552690 | `sub_552690` | anonymous:no-strings | pure-helper |  |
| 005526a0 | `sub_5526A0` | anonymous:no-strings | pure-helper | ->411350 |
| 005526f0 | `sub_5526F0` | anonymous:other-strings | ui-window | IAT:IsWindow,SendMessageA; ->552b30,5527ce |
| 00552b30 | `sub_552B30` | anonymous:no-strings | ui-window | IAT:IsWindow,ShowScrollBar,SendMessageA; ->552b3e,552450 |
| 00552f66 | `sub_552F66` | anonymous:no-strings | pure-helper | ->552020 |
| 00552f80 | `sub_552F80` | anonymous:no-strings | pure-helper | ->4bced0,411350 |
| 00552ff0 | `sub_552FF0` | anonymous:no-strings | pure-helper | ->4db180,411350 |
| 00553030 | `sub_553030` | anonymous:no-strings | ui-window | IAT:IsWindow,IsWindowVisible,GetParent; ->5530ed |
| 0055316d | `sub_55316D` | anonymous:no-strings | pure-helper | ->552ff0 |
| 00553180 | `sub_553180` | anonymous:no-strings | pure-helper | ->413c90 |
| 005531e0 | `sub_5531E0` | anonymous:no-strings | pure-helper | ->553180,413c90 |
| 005532f0 | `sub_5532F0` | anonymous:other-strings | pure-helper | ->55338b,413740 |
| 00553738 | `sub_553738` | library:json | library | ->412da0,553978 |
| 00553c74 | `nullsub_62` | product | pure-helper | ->413c90,413c90 |
| 00555dd3 | `sub_555DD3` | anonymous:other-strings | pure-helper | ->413c90,5531e0 |
| 00556220 | `sub_556220` | anonymous:other-strings | pure-helper | ->4b0360,4b0360 |
| 00556810 | `sub_556810` | anonymous:other-strings | pure-helper | ->413c90,54f0f0 |
| 00557050 | `sub_557050` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 00557100 | `sub_557100` | anonymous:no-strings | pure-helper | ->413c30,5571c9 |
| 005573d0 | `sub_5573D0` | anonymous:other-strings | pure-helper | ->55746b,413740 |
| 00557672 | `sub_557672` | anonymous:other-strings | pure-helper | ->413c90,412da0 |
| 00558ae0 | `sub_558AE0` | anonymous:no-strings | pure-helper | ->578750 |
| 00558b20 | `sub_558B20` | anonymous:no-strings | pure-helper | ->578bc0,558bea |
| 00558c50 | `sub_558C50` | anonymous:no-strings | pure-helper | ->558d10,558d10 |
| 00558d10 | `sub_558D10` | anonymous:no-strings | pure-helper | ->57a3d0 |
| 00558dc0 | `sub_558DC0` | anonymous:other-strings | pure-helper | ->558f3d,413550 |
| 0055a0e0 | `sub_55A0E0` | anonymous:no-strings | pure-helper | ->4878a0,430310 |
| 0055a140 | `sub_55A140` | anonymous:no-strings | pure-helper | ->4ea420,413420 |
| 0055a1d0 | `sub_55A1D0` | anonymous:no-strings | pure-helper |  |
| 0055a230 | `sub_55A230` | anonymous:no-strings | pure-helper | ->55a2c9,55a308 |
| 0055a480 | `sub_55A480` | anonymous:no-strings | pure-helper | ->55b1d0,55a9c0 |
| 0055ab00 | `sub_55AB00` | anonymous:no-strings | pure-helper | ->413550,413550 |
| 0055af10 | `sub_55AF10` | anonymous:no-strings | pure-helper | ->55a9c0,558dc0 |
| 0055b1b0 | `sub_55B1B0` | anonymous:no-strings | pure-helper | ->55b1d0,558dc0 |
| 0055b280 | `sub_55B280` | anonymous:no-strings | pure-helper | ->55b530,55a1d0 |
| 0055b530 | `sub_55B530` | anonymous:no-strings | pure-helper | ->558dc0 |
| 0055b5d0 | `sub_55B5D0` | library:stl | library | ->55b626,55b626 |
| 0055bb20 | `sub_55BB20` | product | pure-helper | IAT:MultiByteToWideChar; ->55bcfa,55bcfa |
| 0055d657 | `sub_55D657` | anonymous:no-strings | pure-helper | ->413c90 |
| 0055d750 | `sub_55D750` | anonymous:no-strings | pure-helper | ->4b0360,4b0360 |
| 0055d8e0 | `sub_55D8E0` | anonymous:other-strings | pure-helper | ->55cbb0,553180 |
| 0055e1b0 | `sub_55E1B0` | product | pure-helper | ->549e50,413740 |
| 0055eac0 | `sub_55EAC0` | anonymous:no-strings | pure-helper | ->55ed70,55eb6e |
| 0055eb6c | `sub_55EB6C` | anonymous:no-strings | pure-helper | ->55eb8b,55ebc5 |
| 0055ece0 | `sub_55ECE0` | anonymous:no-strings | pure-helper | ->55ed40,55f050 |
| 0055f590 | `sub_55F590` | anonymous:no-strings | pure-helper | ->55f5d0,411350 |
| 0055f5d0 | `sub_55F5D0` | anonymous:no-strings | pure-helper | ->4b5920 |
| 0055f6e0 | `sub_55F6E0` | anonymous:no-strings | pure-helper |  |
| 0055f7b0 | `sub_55F7B0` | anonymous:other-strings | ui-window | IAT:SendMessageA; ->55f860,55fc10 |
| 0055fc10 | `sub_55FC10` | anonymous:other-strings | ui-window | IAT:IsWindow; ->55fca5,56d1e0 |
| 0055fd5d | `sub_55FD5D` | anonymous:no-strings | pure-helper | ->55f590 |
| 0055fd70 | `sub_55FD70` | anonymous:no-strings | pure-helper |  |
| 0055fd80 | `sub_55FD80` | anonymous:no-strings | pure-helper |  |
| 0055fd90 | `sub_55FD90` | anonymous:no-strings | pure-helper | ->411350 |
| 0055fdd0 | `sub_55FDD0` | anonymous:no-strings | pure-helper |  |
| 0055fdf0 | `sub_55FDF0` | anonymous:no-strings | pure-helper | ->411350 |
| 0055fe90 | `sub_55FE90` | anonymous:no-strings | pure-helper |  |
| 0055fea0 | `sub_55FEA0` | anonymous:no-strings | pure-helper |  |
| 0055feb0 | `?IsMirror@CMFCControlRenderer@@QBEHXZ` | library:mfc | library |  |
| 0055fec0 | `sub_55FEC0` | anonymous:no-strings | pure-helper |  |
| 0055fed0 | `sub_55FED0` | anonymous:no-strings | pure-helper |  |
| 0055fee0 | `sub_55FEE0` | anonymous:no-strings | pure-helper |  |
| 0055fef0 | `sub_55FEF0` | anonymous:no-strings | pure-helper |  |
| 0055ff00 | `sub_55FF00` | anonymous:no-strings | pure-helper |  |
| 0055ff10 | `sub_55FF10` | anonymous:no-strings | pure-helper |  |
| 0055fff0 | `sub_55FFF0` | anonymous:no-strings | pure-helper | ->413c90,484240 |
| 00560210 | `sub_560210` | anonymous:no-strings | pure-helper |  |
| 00560220 | `sub_560220` | anonymous:no-strings | pure-helper | ->411350 |
| 00560260 | `sub_560260` | anonymous:no-strings | pure-helper | ->560780 |
| 00560290 | `sub_560290` | anonymous:other-strings | pure-helper | ->4b0360,4b4d70 |
| 00560c93 | `sub_560C93` | anonymous:no-strings | pure-helper | ->5600f0 |
| 00560c9e | `sub_560C9E` | anonymous:no-strings | pure-helper | ->560220 |
| 00560ca6 | `sub_560CA6` | anonymous:no-strings | pure-helper | ->5600f0 |
| 00560cc0 | `sub_560CC0` | anonymous:no-strings | pure-helper |  |
| 00560cd0 | `unknown_libname_101` | anonymous:no-strings | pure-helper |  |
| 00560ce0 | `sub_560CE0` | anonymous:no-strings | pure-helper |  |
| 00560cf0 | `sub_560CF0` | anonymous:no-strings | pure-helper |  |
| 00560d10 | `sub_560D10` | anonymous:no-strings | pure-helper |  |
| 00560d20 | `sub_560D20` | anonymous:no-strings | pure-helper |  |
| 00560d60 | `sub_560D60` | anonymous:no-strings | pure-helper |  |
| 00560d70 | `sub_560D70` | anonymous:no-strings | pure-helper |  |
| 00560d90 | `sub_560D90` | anonymous:no-strings | pure-helper |  |
| 00560dc0 | `sub_560DC0` | anonymous:no-strings | pure-helper | ->4b0360,560eea |
| 005611e0 | `sub_5611E0` | anonymous:no-strings | pure-helper |  |
| 005611f0 | `?GetHighlightMenuItemColor@CMFCVisualManagerOffice2003@@UBEKXZ` | library:mfc | library |  |
| 00561200 | `sub_561200` | anonymous:no-strings | pure-helper |  |
| 00561230 | `sub_561230` | anonymous:no-strings | pure-helper |  |
| 00561250 | `unknown_libname_102` | anonymous:no-strings | pure-helper |  |
| 00561260 | `sub_561260` | anonymous:no-strings | pure-helper |  |
| 00561270 | `sub_561270` | anonymous:no-strings | pure-helper |  |
| 00561280 | `sub_561280` | anonymous:no-strings | pure-helper | ->5612c0,411350 |
| 00561400 | `sub_561400` | anonymous:no-strings | pure-helper |  |
| 00561440 | `sub_561440` | anonymous:no-strings | ui-window | IAT:GetParent,IsWindow; ->4b5040,4139f0 |
| 005616c8 | `sub_5616C8` | anonymous:other-strings | pure-helper | IAT:MessageBoxA; ->561280,5617ab |
| 00561860 | `sub_561860` | anonymous:no-strings | pure-helper | ->539db0,411350 |
| 005618a0 | `sub_5618A0` | anonymous:no-strings | pure-helper |  |
| 00561910 | `sub_561910` | anonymous:no-strings | pure-helper |  |
| 00561920 | `sub_561920` | anonymous:no-strings | ui-window | IAT:GetParent,IsWindow; ->561b00,56d1e0 |
| 005619f0 | `sub_5619F0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->413420 |
| 00561a70 | `sub_561A70` | anonymous:no-strings | ui-window | IAT:SendMessageA,InvalidateRect,GetFocus; ->412930,413420 |
| 00562230 | `sub_562230` | anonymous:no-strings | pure-helper | ->562040,561b00 |
| 00562d79 | `sub_562D79` | anonymous:no-strings | pure-helper | ->561860 |
| 00562d90 | `sub_562D90` | anonymous:no-strings | pure-helper | ->56cd30,412da0 |
| 00562f40 | `sub_562F40` | anonymous:no-strings | pure-helper | ->562f80,411350 |
| 00563080 | `sub_563080` | anonymous:no-strings | pure-helper |  |
| 00563120 | `sub_563120` | anonymous:no-strings | pure-helper |  |
| 00563130 | `sub_563130` | anonymous:other-strings | ui-window | IAT:SendMessageA,IsWindow; ->4b6f00,4b6f00 |
| 00563ed7 | `sub_563ED7` | anonymous:no-strings | pure-helper | IAT:?CreateFromArray@CxImage@@QAE_NPAEIIII_N@Z,?Resample@CxImage@@QAE_NHHHPAV1@@Z,?GetPixelColor@CxImage@@QAE?AUtagRGBQUAD@@HH_N@Z; ->562f40,564800 |
| 005641a0 | `sub_5641A0` | anonymous:other-strings | pure-helper | IAT:FindResourceA,SizeofResource,LoadResource; ->413740,547dd0 |
| 005643ff | `sub_5643FF` | anonymous:no-strings | pure-helper | IAT:CreateDIBSection,DeleteObject,FindResourceA; ->413c90,563ef0 |
| 00564800 | `sub_564800` | anonymous:other-strings | pure-helper | IAT:FindResourceA,LoadResource,SizeofResource; ->42efe0,564949 |
| 00564940 | `sub_564940` | anonymous:no-strings | pure-helper | ->412e80 |
| 005649c0 | `sub_5649C0` | anonymous:no-strings | pure-helper |  |
| 005649d0 | `sub_5649D0` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 00564a60 | `sub_564A60` | anonymous:no-strings | pure-helper |  |
| 00564a90 | `sub_564A90` | anonymous:no-strings | pure-helper |  |
| 00564ac0 | `sub_564AC0` | anonymous:no-strings | pure-helper |  |
| 00564af0 | `sub_564AF0` | anonymous:no-strings | ui-window | IAT:GetParent,IsWindow,PostMessageA |
| 00564b30 | `sub_564B30` | anonymous:no-strings | pure-helper |  |
| 00564b90 | `sub_564B90` | anonymous:no-strings | pure-helper | ->564b30 |
| 00564f1d | `sub_564F1D` | anonymous:no-strings | pure-helper | ->5649d0 |
| 00564f30 | `sub_564F30` | anonymous:no-strings | pure-helper |  |
| 00564f40 | `sub_564F40` | anonymous:no-strings | pure-helper | ->411350 |
| 00564f80 | `sub_564F80` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->564fe4,4139f0 |
| 005650c0 | `sub_5650C0` | anonymous:no-strings | ui-window | IAT:GetParent,SendMessageA |
| 00565100 | `sub_565100` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 00565140 | `sub_565140` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 00565180 | `sub_565180` | anonymous:other-strings | ui-window|gdi-draw | IAT:FindResourceA,LoadResource,LockResource; ->5651e0,565200 |
| 00565740 | `sub_565740` | anonymous:no-strings | ui-window | IAT:SendMessageA,FindResourceA,LoadResource; ->5651a0,565180 |
| 00565880 | `sub_565880` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 00565d30 | `sub_565D30` | anonymous:no-strings | pure-helper |  |
| 00565d40 | `sub_565D40` | anonymous:other-strings | pure-helper | ->4b5920,411350 |
| 00565dd0 | `sub_565DD0` | anonymous:other-strings | pure-helper |  |
| 00565de0 | `sub_565DE0` | anonymous:no-strings | pure-helper |  |
| 00565df0 | `sub_565DF0` | anonymous:no-strings | pure-helper | ->565e30,411350 |
| 00565ec0 | `sub_565EC0` | anonymous:no-strings | pure-helper |  |
| 00565f00 | `sub_565F00` | anonymous:other-strings | pure-helper |  |
| 00565f60 | `sub_565F60` | anonymous:no-strings | pure-helper | ->411350 |
| 00565fa0 | `sub_565FA0` | anonymous:no-strings | pure-helper | ->4b5920,411350 |
| 005660f0 | `sub_5660F0` | anonymous:no-strings | pure-helper |  |
| 00566110 | `sub_566110` | anonymous:no-strings | pure-helper | ->50d0e0,411350 |
| 00566160 | `sub_566160` | anonymous:no-strings | ui-window | IAT:GetClientRect; ->4e57a0,5661d8 |
| 00566240 | `sub_566240` | anonymous:other-strings | ui-window | IAT:GetClientRect; ->412da0,413740 |
| 00566350 | `sub_566350` | anonymous:no-strings | pure-helper |  |
| 005664d0 | `sub_5664D0` | anonymous:no-strings | pure-helper |  |
| 005664f0 | `sub_5664F0` | anonymous:no-strings | pure-helper |  |
| 0056650a | `sub_56650A` | anonymous:no-strings | pure-helper | ->566110 |
| 005665a0 | `sub_5665A0` | anonymous:no-strings | pure-helper |  |
| 005665b0 | `sub_5665B0` | anonymous:no-strings | pure-helper | ->413c90 |
| 00566650 | `sub_566650` | anonymous:no-strings | gdi-draw | IAT:CopyRect,InflateRect,GetObjectA; ->566690,411350 |
| 00566990 | `sub_566990` | anonymous:no-strings | ui-window | IAT:GetClientRect; ->5669b2,566c87 |
| 00566ca4 | `sub_566CA4` | anonymous:no-strings | ui-window | IAT:GetClientRect,PtInRect,InvalidateRect; ->413c90,566e81 |
| 00567350 | `sub_567350` | anonymous:other-strings | clipboard | IAT:ShellExecuteExA,GetModuleFileNameA,OpenClipboard; ->4afff0,5675f4 |
| 00567a52 | `sub_567A52` | anonymous:other-strings | ui-window | IAT:SHGetPathFromIDListA,SendMessageA,CoInitialize; ->413c90,567acb |
| 00567db0 | `sub_567DB0` | anonymous:no-strings | pure-helper | ->50f210,411350 |
| 00567e00 | `sub_567E00` | anonymous:no-strings | pure-helper | ->468ea0,567ec0 |
| 00567fd0 | `sub_567FD0` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 00568070 | `sub_568070` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->568084 |
| 005680a0 | `sub_5680A0` | anonymous:no-strings | ui-window | IAT:SendMessageA; ->413420,568125 |
| 005681a0 | `sub_5681A0` | anonymous:no-strings | pure-helper | ->568460,412da0 |
| 00568448 | `sub_568448` | anonymous:no-strings | pure-helper | ->413c90,568687 |
| 0056890b | `sub_56890B` | anonymous:no-strings | pure-helper | ->567db0 |
| 00568920 | `sub_568920` | anonymous:no-strings | pure-helper | ->568960,411350 |
| 00568960 | `sub_568960` | anonymous:no-strings | pure-helper | ->44e8c0,50d0e0 |
| 00568a20 | `sub_568A20` | anonymous:no-strings | pure-helper |  |
| 00568a90 | `sub_568A90` | anonymous:no-strings | pure-helper | ->50d1a0,413550 |
| 00568e40 | `sub_568E40` | anonymous:other-strings | ui-window | IAT:MessageBoxA,SendMessageA; ->413550,4764b0 |
| 005697e4 | `nullsub_64` | anonymous:no-strings | ui-window | IAT:SendMessageA,IsWindow; ->413c90,413c90 |
| 00569a00 | `sub_569A00` | product | pure-helper | ->412da0,413740 |
| 00569c88 | `sub_569C88` | anonymous:no-strings | ui-window | IAT:IsWindow; ->568920,569cda |
| 00569df0 | `sub_569DF0` | anonymous:no-strings | ui-window | IAT:IsWindow,GetSystemMetrics,GetWindowRect; ->569e01,569e17 |
| 00569f70 | `sub_569F70` | anonymous:no-strings | pure-helper |  |
| 0056a010 | `sub_56A010` | anonymous:no-strings | pure-helper |  |
| 0056a020 | `sub_56A020` | anonymous:no-strings | pure-helper |  |
| 0056a030 | `sub_56A030` | anonymous:no-strings | ui-window | IAT:GetWindowRect,SetWindowLongA,LoadBitmapW; ->411350,56a25c |
| 0056a380 | `sub_56A380` | anonymous:no-strings | ui-window | IAT:SendMessageA,GetParent,GetCursorPos; ->56a3d8,56b910 |
| 0056a4b0 | `sub_56A4B0` | anonymous:no-strings | pure-helper | ->56cd30 |
| 0056a5c0 | `sub_56A5C0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->56a090,548e80 |
| 0056a800 | `?OnSize@CPreviewViewEx@@IAEXIHH@Z_5` | library:cpp-other | library | IAT:GetClientRect,KillTimer,IsWindow; ->56a820,56a840 |
| 0056a9e0 | `sub_56A9E0` | anonymous:no-strings | ui-window | IAT:GetParent,InvalidateRect,SetTimer; ->56aa0c |
| 0056aa60 | `sub_56AA60` | anonymous:no-strings | pure-helper | ->4174b0,42b260 |
| 0056ac30 | `sub_56AC30` | anonymous:other-strings | pure-helper | ->503400,56ae17 |
| 0056b2d1 | `sub_56B2D1` | anonymous:other-strings | pure-helper | IAT:GetSubMenu,GetMenuItemID,RemoveMenu; ->413c90,4bcf60 |
| 0056bf20 | `sub_56BF20` | anonymous:no-strings | pure-helper | ->413c90,522460 |
| 0056c2a0 | `sub_56C2A0` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 0056cd20 | `sub_56CD20` | anonymous:other-strings | pure-helper | IAT:LoadCursorA; ->41d5d0,56ce85 |
| 0056cec0 | `sub_56CEC0` | anonymous:no-strings | pure-helper | ->4b5920,56cf58 |
| 0056d140 | `sub_56D140` | anonymous:no-strings | ui-window | IAT:IsWindow; ->56d150 |
| 0056d1e0 | `sub_56D1E0` | anonymous:no-strings | ui-window | IAT:CreateSolidBrush,IsWindow,RedrawWindow |
| 0056d287 | `sub_56D287` | anonymous:other-strings | pure-helper | ->56cec0,4b0360 |
| 0056e470 | `sub_56E470` | anonymous:other-strings | pure-helper | ->56e4a7,4139f0 |
| 0056e840 | `sub_56E840` | anonymous:no-strings | pure-helper |  |
| 0056e850 | `sub_56E850` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 0056ed4f | `sub_56ED4F` | anonymous:other-strings | pure-helper | ->413c90,4b4d70 |
| 0056ee10 | `sub_56EE10` | anonymous:no-strings | pure-helper | ->413c90 |
| 0056ee50 | `sub_56EE50` | anonymous:other-strings | pure-helper | ->56ee10 |
| 0056eed0 | `sub_56EED0` | anonymous:no-strings | pure-helper | ->56ef3a,56ef3a |
| 0056efa0 | `sub_56EFA0` | anonymous:no-strings | pure-helper | ->50d0e0,411350 |
| 0056f010 | `sub_56F010` | anonymous:no-strings | pure-helper |  |
| 0056f050 | `sub_56F050` | anonymous:no-strings | pure-helper | IAT:LoadIconW; ->4b6f00,4b6f00 |
| 0056fec0 | `sub_56FEC0` | anonymous:no-strings | ui-window | IAT:IsWindow; ->56d1e0,548960 |
| 0056ff20 | `sub_56FF20` | anonymous:other-strings | pure-helper | ->412da0,413740 |
| 0056ffd0 | `sub_56FFD0` | anonymous:no-strings | pure-helper | IAT:LoadMenuW,GetSubMenu; ->57008e,57008e |
| 005700f0 | `sub_5700F0` | anonymous:no-strings | pure-helper | IAT:LoadMenuW,GetSubMenu; ->5701ae,5701ae |
| 00570204 | `sub_570204` | anonymous:other-strings | pure-helper | ->56efa0,40be70 |
| 005711e0 | `sub_5711E0` | anonymous:no-strings | pure-helper | ->40cd80,574840 |
| 005713f0 | `sub_5713F0` | anonymous:no-strings | pure-helper | ->571740,574770 |
| 00571740 | `sub_571740` | anonymous:no-strings | pure-helper | ->558dc0,558dc0 |
| 00571860 | `sub_571860` | anonymous:no-strings | pure-helper | ->57191e,5723a0 |
| 00571e20 | `sub_571E20` | anonymous:no-strings | pure-helper |  |
| 00571f40 | `sub_571F40` | anonymous:no-strings | pure-helper | ->571e20,571fa7 |
| 00572350 | `sub_572350` | anonymous:no-strings | pure-helper | ->572400,5747c0 |
| 00572444 | `nullsub_68` | product | pure-helper | ->40d7f0,413420 |
| 00574770 | `sub_574770` | anonymous:no-strings | pure-helper | ->574770,571e20 |
| 00574840 | `sub_574840` | anonymous:no-strings | pure-helper | ->5748b1,5748f3 |
| 00574ca1 | `sub_574CA1` | library:stl | library | ->574de0,574d0b |
| 00574de0 | `sub_574DE0` | anonymous:no-strings | pure-helper | ->574e10,574980 |
| 00574e10 | `sub_574E10` | anonymous:no-strings | pure-helper |  |
| 00574e30 | `sub_574E30` | anonymous:no-strings | pure-helper | ->574e70,411350 |
| 00574e70 | `sub_574E70` | anonymous:other-strings | pure-helper | ->4b5920 |
| 00574f70 | `sub_574F70` | anonymous:no-strings | pure-helper |  |
| 00574f90 | `sub_574F90` | anonymous:no-strings | pure-helper |  |
| 00574fa0 | `sub_574FA0` | anonymous:no-strings | pure-helper | ->5752b0 |
| 005750b0 | `sub_5750B0` | anonymous:other-strings | pure-helper |  |
| 00575190 | `j_?OnOK@CDialog@@MAEXXZ` | named-other | pure-helper | ->413550,57525b |
| 00575300 | `sub_575300` | anonymous:no-strings | pure-helper | ->413550,5751a0 |
| 00575335 | `sub_575335` | anonymous:no-strings | pure-helper | ->574e30,5755c0 |
| 005755c0 | `sub_5755C0` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar,WideCharToMultiByte; ->575340,413420 |
| 00575780 | `sub_575780` | anonymous:no-strings | pure-helper | ->4d3a30,413c90 |
| 005758a0 | `sub_5758A0` | anonymous:no-strings | pure-helper |  |
| 005758b0 | `sub_5758B0` | anonymous:no-strings | pure-helper |  |
| 005758c0 | `sub_5758C0` | anonymous:other-strings | pure-helper | ->4bcf60,5755e0 |
| 00575aa0 | `sub_575AA0` | anonymous:other-strings | pure-helper | ->4bcf60,5755e0 |
| 00575c70 | `sub_575C70` | anonymous:no-strings | ui-window | IAT:SetWindowLongA,SendMessageA,IsWindow; ->4bced0,411350 |
| 00576290 | `sub_576290` | anonymous:other-strings | ui-window | IAT:IsWindow; ->5762b3,575340 |
| 00576430 | `sub_576430` | anonymous:other-strings | pure-helper | ->4a5330,576290 |
| 00576bb0 | `sub_576BB0` | anonymous:other-strings | pure-helper | ->457ec0,576bd6 |
| 00576dc0 | `sub_576DC0` | anonymous:no-strings | pure-helper | IAT:CreatePopupMenu,EnableMenuItem,GetCursorPos; ->4136e0,4f0a90 |
| 00576f30 | `sub_576F30` | anonymous:no-strings | ui-window | IAT:GetParent,SendMessageA,IsWindow; ->567700,413c90 |
| 00577240 | `sub_577240` | anonymous:no-strings | ui-window | IAT:IsWindow,GetClientRect,CreateSolidBrush; ->577240,4f34f0 |
| 005773f0 | `sub_5773F0` | anonymous:other-strings | ui-window | IAT:IsWindow,PostMessageA; ->5770d0,4bced0 |
| 005779eb | `sub_5779EB` | anonymous:other-strings | pure-helper | ->413c90,412da0 |
| 00577bd0 | `sub_577BD0` | anonymous:no-strings | pure-helper |  |
| 00577e90 | `sub_577E90` | anonymous:no-strings | pure-helper | ->577c10 |
| 005782c0 | `sub_5782C0` | library:zlib | library | ->577eb0,578655 |
| 00578710 | `sub_578710` | anonymous:no-strings | pure-helper |  |
| 00578750 | `sub_578750` | anonymous:no-strings | pure-helper |  |
| 00578940 | `sub_578940` | library:zlib | library | ->578996,578a3e |
| 0057a3d0 | `sub_57A3D0` | anonymous:no-strings | pure-helper |  |
| 0057a440 | `sub_57A440` | anonymous:no-strings | pure-helper | ->57a567,57a567 |
| 0057ab00 | `sub_57AB00` | anonymous:no-strings | pure-helper |  |
| 0057ab50 | `sub_57AB50` | anonymous:no-strings | pure-helper | ->58e800 |
| 0057ac10 | `sub_57AC10` | anonymous:no-strings | pure-helper | ->58e800 |
| 0057ad80 | `sub_57AD80` | anonymous:no-strings | pure-helper | ->588360,57ae13 |
| 0057ae70 | `sub_57AE70` | anonymous:no-strings | pure-helper | ->588360,57af0e |
| 0057afe0 | `sub_57AFE0` | anonymous:other-strings | pure-helper | IAT:ImmGetCompositionStringW,GetCaretBlinkTime; ->4303d0,5ab170 |
| 0057b3f0 | `sub_57B3F0` | anonymous:other-strings | ui-window | IAT:OleInitialize,GetModuleHandleA,GetProcAddress; ->5a5440,5a9040 |
| 0057b7d0 | `sub_57B7D0` | anonymous:no-strings | pure-helper | IAT:GetSystemMetrics |
| 0057b8a0 | `sub_57B8A0` | anonymous:no-strings | pure-helper | IAT:DoDragDrop,GetKeyState,CreateRectRgnIndirect; ->5b1d10,5b8b00 |
| 0057ba50 | `sub_57BA50` | anonymous:no-strings | pure-helper | IAT:WideCharToMultiByte |
| 0057ba70 | `sub_57BA70` | anonymous:no-strings | pure-helper | IAT:WideCharToMultiByte |
| 0057baa0 | `sub_57BAA0` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar,WideCharToMultiByte; ->57bb02,4252d0 |
| 0057bb50 | `sub_57BB50` | anonymous:other-strings | pure-helper | IAT:MultiByteToWideChar,WideCharToMultiByte,CreateRectRgn; ->57bb8e,4303d0 |
| 0057c7f0 | `sub_57C7F0` | anonymous:no-strings | pure-helper | IAT:ImmGetContext,ImmGetCompositionStringW,ImmNotifyIME; ->462a70,57c898 |
| 0057d070 | `sub_57D070` | anonymous:no-strings | ui-window | IAT:MultiByteToWideChar,GetDlgCtrlID,SystemParametersInfoA; ->57ce70,57d20c |
| 0057ef50 | `sub_57EF50` | anonymous:no-strings | pure-helper |  |
| 0057ef90 | `sub_57EF90` | anonymous:no-strings | pure-helper | IAT:DefWindowProcA |
| 0057efb0 | `sub_57EFB0` | anonymous:no-strings | pure-helper |  |
| 0057efd0 | `sub_57EFD0` | anonymous:no-strings | ui-window | IAT:SetTimer |
| 0057f040 | `sub_57F040` | anonymous:no-strings | ui-window | IAT:KillTimer |
| 0057f070 | `sub_57F070` | anonymous:no-strings | ui-window | IAT:SetTimer,KillTimer; ->57f0b2 |
| 0057f0d0 | `sub_57F0D0` | anonymous:no-strings | pure-helper | ->5bb600,5b2f00 |
| 0057f140 | `sub_57F140` | anonymous:no-strings | ui-window | IAT:PostMessageA |
| 0057f1a0 | `sub_57F1A0` | anonymous:no-strings | pure-helper | IAT:SetCapture,ReleaseCapture |
| 0057f1f0 | `sub_57F1F0` | anonymous:no-strings | pure-helper | ->57b950 |
| 0057f240 | `sub_57F240` | anonymous:no-strings | pure-helper |  |
| 0057f260 | `sub_57F260` | anonymous:no-strings | pure-helper | IAT:NotifyWinEvent,HideCaret,DestroyCaret; ->5828e0,5ac460 |
| 0057f330 | `sub_57F330` | anonymous:no-strings | pure-helper | ->5b3270 |
| 0057f430 | `sub_57F430` | anonymous:no-strings | pure-helper | ->57f330 |
| 0057f440 | `sub_57F440` | anonymous:no-strings | ui-window | IAT:SendMessageA,GetParent; ->57f330 |
| 0057f7b0 | `sub_57F7B0` | anonymous:no-strings | pure-helper | IAT:SetWindowLongA |
| 0057f7d0 | `sub_57F7D0` | anonymous:no-strings | pure-helper | IAT:GetDlgCtrlID |
| 0057f7e0 | `sub_57F7E0` | anonymous:no-strings | ui-window | IAT:GetParent,SendMessageA,MultiByteToWideChar; ->5ac5c0,582f70 |
| 0057fbb0 | `sub_57FBB0` | anonymous:no-strings | pure-helper | ->455170,455170 |
| 0057fbf0 | `sub_57FBF0` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar,WideCharToMultiByte,LCMapStringW; ->57ce70,57fcb8 |
| 00580170 | `sub_580170` | anonymous:no-strings | pure-helper | ->580240,5b84c0 |
| 00580260 | `sub_580260` | anonymous:no-strings | pure-helper | ->5b84c0 |
| 00580330 | `sub_580330` | anonymous:no-strings | pure-helper | IAT:IsClipboardFormatAvailable; ->5adf10 |
| 005803c0 | `sub_5803C0` | anonymous:other-strings | clipboard | IAT:GlobalUnlock,Sleep,GetClipboardData; ->5803e0,57ab50 |
| 00580890 | `sub_580890` | anonymous:no-strings | pure-helper | IAT:AppendMenuA |
| 00580e70 | `sub_580E70` | anonymous:no-strings | pure-helper |  |
| 005812c0 | `sub_5812C0` | anonymous:no-strings | pure-helper | IAT:ImmGetContext,ImmSetCompositionWindow,ImmSetCompositionFontW; ->5823f0,5ae670 |
| 00581b50 | `sub_581B50` | anonymous:no-strings | ui-window|clipboard | IAT:EmptyClipboard,GlobalAlloc,MultiByteToWideChar; ->5803e0,58b830 |
| 00582370 | `sub_582370` | anonymous:other-strings | pure-helper | IAT:GlobalLock,GlobalSize,GlobalUnlock; ->5b8b00,5827c0 |
| 005828e0 | `sub_5828E0` | anonymous:no-strings | ui-window | IAT:CreateBitmap,CreateCaret,ShowCaret; ->564800,582d8b |
| 00582f20 | `sub_582F20` | anonymous:no-strings | pure-helper |  |
| 00582f50 | `sub_582F50` | anonymous:other-strings | pure-helper |  |
| 00582f60 | `sub_582F60` | library:json | library | ->582fcb,582fe2 |
| 005832d0 | `sub_5832D0` | anonymous:no-strings | pure-helper | ->583300 |
| 00583300 | `sub_583300` | anonymous:no-strings | pure-helper |  |
| 00583306 | `sub_583306` | anonymous:no-strings | pure-helper | ->57b3f0 |
| 005833b0 | `sub_5833B0` | anonymous:no-strings | pure-helper |  |
| 005833e0 | `sub_5833E0` | anonymous:other-strings | gdi-draw | IAT:GetModuleHandleA,SystemParametersInfoA,CreateFontIndirectW; ->5834f6,583579 |
| 00583a10 | `sub_583A10` | anonymous:no-strings | pure-helper |  |
| 00583a40 | `sub_583A40` | anonymous:no-strings | pure-helper | ->583640 |
| 00583a60 | `sub_583A60` | anonymous:no-strings | pure-helper | IAT:DeleteObject |
| 00583b00 | `sub_583B00` | anonymous:no-strings | pure-helper | IAT:MultiByteToWideChar; ->583b7b,58b880 |
| 00583bd0 | `sub_583BD0` | anonymous:no-strings | pure-helper | ->583c00 |
| 00583c00 | `sub_583C00` | anonymous:no-strings | pure-helper | IAT:DeleteDC |
| 00583cb0 | `sub_583CB0` | anonymous:no-strings | pure-helper | ->583c00 |
| 00583cc0 | `sub_583CC0` | anonymous:no-strings | pure-helper |  |
| 00583cd0 | `sub_583CD0` | anonymous:no-strings | gdi-draw | IAT:CreateCompatibleDC,SetTextAlign |
| 00583d00 | `sub_583D00` | anonymous:no-strings | pure-helper | IAT:SetTextAlign |
| 00583d30 | `sub_583D30` | anonymous:no-strings | gdi-draw | IAT:CreateCompatibleDC,CreateCompatibleBitmap,SelectObject |
| 00583da0 | `sub_583DA0` | anonymous:no-strings | gdi-draw | IAT:SelectObject,DeleteObject,CreatePen |
| 00583e60 | `sub_583E60` | anonymous:no-strings | pure-helper | IAT:GetDeviceCaps |
| 00583e70 | `sub_583E70` | anonymous:no-strings | pure-helper | IAT:MulDiv |
| 00583e90 | `sub_583E90` | anonymous:no-strings | pure-helper | IAT:MoveToEx |
| 00583eb0 | `sub_583EB0` | anonymous:no-strings | gdi-draw | IAT:LineTo,DeleteObject,GetNearestColor; ->583fa5,58afa0 |
| 00584ac0 | `sub_584AC0` | anonymous:no-strings | gdi-draw | IAT:SelectObject,ExtTextOutW,ExtTextOutA; ->584b1a,583b00 |
| 005852c0 | `sub_5852C0` | anonymous:no-strings | gdi-draw | IAT:SelectObject,GetTextMetricsA; ->585302 |
| 00585340 | `sub_585340` | anonymous:no-strings | gdi-draw | IAT:SelectObject,GetTextMetricsA; ->585382 |
| 005853c0 | `sub_5853C0` | anonymous:no-strings | gdi-draw | IAT:SelectObject,GetTextMetricsA; ->585402 |
| 00585440 | `sub_585440` | anonymous:no-strings | gdi-draw | IAT:SelectObject,GetTextMetricsA; ->585482 |
| 005854c0 | `sub_5854C0` | anonymous:no-strings | gdi-draw | IAT:SelectObject,GetTextMetricsA,IntersectClipRect; ->585502 |
| 00585590 | `sub_585590` | anonymous:no-strings | pure-helper |  |
| 005855a0 | `unknown_libname_104` | anonymous:no-strings | pure-helper |  |
| 005855b0 | `sub_5855B0` | anonymous:no-strings | pure-helper | ->5855e0 |
| 005855e0 | `sub_5855E0` | anonymous:no-strings | pure-helper |  |
| 00585660 | `sub_585660` | anonymous:no-strings | pure-helper | ->5855e0 |
| 00585670 | `sub_585670` | anonymous:no-strings | gdi-draw | IAT:CreateCompatibleDC,GetDeviceCaps,DeleteDC |
| 00585850 | `sub_585850` | anonymous:no-strings | pure-helper | ->585870 |
| 00585950 | `sub_585950` | anonymous:no-strings | pure-helper | ->57ce70,5859cd |
| 00585a00 | `sub_585A00` | anonymous:no-strings | pure-helper |  |
| 00585a10 | `sub_585A10` | anonymous:no-strings | pure-helper | ->585a70,585a9b |
| 00586af0 | `sub_586AF0` | anonymous:other-strings | pure-helper | ->586b7a,586b7a |
| 00586c00 | `sub_586C00` | anonymous:no-strings | pure-helper |  |
| 00586c30 | `sub_586C30` | anonymous:no-strings | pure-helper |  |
| 00586c60 | `sub_586C60` | anonymous:other-strings | pure-helper | ->58ad90,586e10 |
| 005872d0 | `sub_5872D0` | anonymous:no-strings | pure-helper | ->430570,5874c0 |
| 00587850 | `sub_587850` | anonymous:no-strings | pure-helper | ->587040,585950 |
| 005881c0 | `sub_5881C0` | anonymous:other-strings | pure-helper | ->585950 |
| 00588350 | `unknown_libname_105` | anonymous:no-strings | pure-helper |  |
| 00588360 | `sub_588360` | anonymous:no-strings | pure-helper | ->5883fc |
| 00588430 | `sub_588430` | anonymous:no-strings | pure-helper | IAT:GetMonitorInfoA,SystemParametersInfoA,GetWindowLongA; ->588440,58860a |
| 00588710 | `sub_588710` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 00588730 | `sub_588730` | anonymous:no-strings | gdi-draw|sync-thread | IAT:CreateCompatibleDC,SelectObject,StretchBlt; ->5888b6,5888b6 |
| 005888f0 | `sub_5888F0` | anonymous:no-strings | pure-helper | IAT:DeleteObject; ->588950,5c5600 |
| 00588950 | `sub_588950` | anonymous:other-strings | ui-window|gdi-draw | IAT:GetWindowLongA,CreateWindowExA,MapWindowPoints; ->588b68 |
| 00588b90 | `?SetVisible@CMFCToolBarButton@@QAEXH@Z` | library:mfc | library |  |
| 00588ba0 | `unknown_libname_106` | anonymous:no-strings | pure-helper |  |
| 00588bb0 | `sub_588BB0` | anonymous:no-strings | ui-window|gdi-draw | IAT:GetWindowRect,GetDC,SelectObject; ->589ab0,583b00 |
| 00588f90 | `sub_588F90` | anonymous:no-strings | pure-helper |  |
| 00588fa0 | `sub_588FA0` | anonymous:no-strings | ui-window | IAT:InvalidateRect; ->58a060 |
| 00589010 | `sub_589010` | anonymous:no-strings | ui-window | IAT:SendMessageA |
| 00589030 | `sub_589030` | anonymous:no-strings | pure-helper | ->58905b |
| 00589080 | `sub_589080` | anonymous:other-strings | pure-helper | ->5c4e20,43cc20 |
| 005892f0 | `sub_5892F0` | anonymous:no-strings | ui-window|gdi-draw | IAT:SetBkColor,FillRect,SetTextColor; ->5c5830,5c57d0 |
| 0058a060 | `sub_58A060` | anonymous:no-strings | ui-window | IAT:GetWindowRect,SendMessageA; ->589ab0 |
| 0058ab10 | `sub_58AB10` | anonymous:no-strings | pure-helper | IAT:GetProcAddress |
| 0058ab30 | `sub_58AB30` | anonymous:no-strings | pure-helper |  |
| 0058ab40 | `sub_58AB40` | anonymous:no-strings | pure-helper | IAT:FreeLibrary; ->58ad20 |
| 0058ab90 | `sub_58AB90` | anonymous:no-strings | pure-helper |  |
| 0058ac50 | `sub_58AC50` | anonymous:no-strings | pure-helper | ->582f60 |
| 0058ad20 | `sub_58AD20` | anonymous:other-strings | pure-helper | ->58adc2,58adf8 |
| 0058ae40 | `sub_58AE40` | anonymous:other-strings | pure-helper | ->58aff1,58b00f |
| 0058b790 | `sub_58B790` | anonymous:no-strings | pure-helper |  |
| 0058b880 | `sub_58B880` | anonymous:other-strings | pure-helper | ->58b9b1,58b9b1 |
| 0058ba00 | `sub_58BA00` | anonymous:no-strings | pure-helper | ->58b830,4303d0 |
| 0058baf0 | `sub_58BAF0` | anonymous:no-strings | pure-helper | ->58bbb2,58bbe9 |
| 0058bc10 | `sub_58BC10` | anonymous:no-strings | pure-helper | ->58baf0 |
| 0058bc60 | `sub_58BC60` | anonymous:no-strings | pure-helper |  |
| 0058bc90 | `sub_58BC90` | anonymous:no-strings | pure-helper | ->58bce0,58bcfa |
| 0058c180 | `sub_58C180` | anonymous:no-strings | pure-helper | ->58e800,58e660 |
| 0058c310 | `sub_58C310` | anonymous:no-strings | pure-helper |  |
| 0058c440 | `sub_58C440` | anonymous:no-strings | pure-helper | ->58d980 |
| 0058c4b0 | `sub_58C4B0` | anonymous:no-strings | pure-helper | ->58ca10 |
| 0058c540 | `sub_58C540` | anonymous:no-strings | pure-helper |  |
| 0058c5d0 | `sub_58C5D0` | anonymous:no-strings | pure-helper | ->58c605,58c605 |
| 0058cbc0 | `sub_58CBC0` | anonymous:other-strings | pure-helper | ->58cc34,58cc32 |
| 0058d500 | `sub_58D500` | anonymous:no-strings | pure-helper | ->58de30,58de30 |
| 0058d530 | `sub_58D530` | anonymous:no-strings | pure-helper | ->58d561,58d592 |
| 0058d5b0 | `sub_58D5B0` | anonymous:no-strings | pure-helper | ->58e220,58e220 |
| 0058d630 | `sub_58D630` | anonymous:no-strings | pure-helper | ->58ddb0,58ddb0 |
| 0058d6a0 | `sub_58D6A0` | anonymous:no-strings | pure-helper | ->58dd20,58dd20 |
| 0058d6e0 | `sub_58D6E0` | anonymous:no-strings | pure-helper | ->58dfa0,58dfa0 |
| 0058d720 | `sub_58D720` | anonymous:no-strings | pure-helper | ->58d74b |
| 0058d770 | `?try_lock_for@stl_critical_section_concrt@details@Concurrency@@UAE_NI@Z` | library:concurrency | library | ->58de30 |
| 0058d780 | `sub_58D780` | anonymous:no-strings | pure-helper |  |
| 0058d790 | `sub_58D790` | anonymous:no-strings | pure-helper | ->58df40,58df40 |
| 0058d7e0 | `sub_58D7E0` | anonymous:no-strings | pure-helper | ->58e570 |
| 0058d860 | `sub_58D860` | anonymous:no-strings | pure-helper | ->58e070,58d8a2 |
| 0058d920 | `?try_lock_for@stl_critical_section_concrt@details@Concurrency@@UAE_NI@Z_0` | library:concurrency | library | ->58dfa0 |
| 0058d930 | `sub_58D930` | anonymous:no-strings | pure-helper | ->58e220,58e220 |
| 0058d9f0 | `sub_58D9F0` | anonymous:no-strings | pure-helper | ->42ebf0,58da36 |
| 0058da70 | `sub_58DA70` | anonymous:no-strings | pure-helper | ->58e130,58e190 |
| 0058db00 | `sub_58DB00` | anonymous:other-strings | pure-helper | ->58e190,42b1a0 |
| 0058dbc0 | `sub_58DBC0` | anonymous:no-strings | pure-helper | ->58e220,42b260 |
| 0058dc40 | `sub_58DC40` | anonymous:no-strings | pure-helper | ->58e220,42b260 |
| 0058dd20 | `sub_58DD20` | anonymous:no-strings | pure-helper | ->58dd4e,58dd5b |
| 0058ddb0 | `sub_58DDB0` | anonymous:no-strings | pure-helper | ->58dded,58ddfa |
| 0058df40 | `sub_58DF40` | anonymous:no-strings | pure-helper | ->58e570,58e3f0 |
| 0058dfa0 | `sub_58DFA0` | anonymous:no-strings | pure-helper | ->58e570,58e570 |
| 0058e070 | `sub_58E070` | anonymous:no-strings | pure-helper | ->58e570,58e480 |
| 0058e190 | `sub_58E190` | anonymous:no-strings | pure-helper | ->42b260 |
| 0058e220 | `sub_58E220` | anonymous:no-strings | pure-helper | ->58e5d0,58e2ad |
| 0058e380 | `sub_58E380` | anonymous:no-strings | pure-helper | ->58e570 |
| 0058e3c0 | `sub_58E3C0` | anonymous:no-strings | pure-helper |  |
| 0058e3f0 | `sub_58E3F0` | anonymous:no-strings | pure-helper | ->42b260,58e439 |
| 0058e4f0 | `sub_58E4F0` | anonymous:no-strings | pure-helper |  |
| 0058e5d0 | `sub_58E5D0` | anonymous:other-strings | pure-helper | ->58e4f0,42b2c0 |
| 0058e660 | `sub_58E660` | anonymous:no-strings | pure-helper | ->58e220,58e220 |
| 0058e7c0 | `sub_58E7C0` | anonymous:no-strings | pure-helper | ->58e86f,58e88c |
| 0058e9f0 | `sub_58E9F0` | anonymous:no-strings | pure-helper | ->58ea8d,58eaa8 |
| 0058eb70 | `sub_58EB70` | anonymous:no-strings | pure-helper | ->436260,5c9b40 |
| 0058ee60 | `sub_58EE60` | anonymous:no-strings | pure-helper | ->58ef00 |
| 0058ef00 | `sub_58EF00` | anonymous:no-strings | pure-helper | ->42b100,42b100 |
| 0058f0d0 | `sub_58F0D0` | anonymous:no-strings | pure-helper | ->58f17c,4e9d70 |
| 0058f1f0 | `sub_58F1F0` | anonymous:no-strings | pure-helper |  |
| 0058f220 | `sub_58F220` | anonymous:no-strings | pure-helper |  |
| 0058f250 | `sub_58F250` | anonymous:no-strings | pure-helper |  |
| 0058f290 | `sub_58F290` | anonymous:no-strings | pure-helper |  |
| 0058f310 | `sub_58F310` | anonymous:no-strings | pure-helper |  |
| 0058f340 | `sub_58F340` | anonymous:no-strings | pure-helper |  |
| 0058f380 | `sub_58F380` | anonymous:no-strings | pure-helper | ->58f4d7,58f560 |
| 0058f7f0 | `sub_58F7F0` | anonymous:no-strings | pure-helper |  |
| 0058f830 | `sub_58F830` | anonymous:no-strings | pure-helper | ->58f8c0,58f840 |
| 0058fa30 | `sub_58FA30` | anonymous:no-strings | pure-helper |  |
| 0058fa50 | `sub_58FA50` | anonymous:no-strings | pure-helper |  |
| 0058fad0 | `sub_58FAD0` | anonymous:no-strings | pure-helper |  |
| 0058fae0 | `sub_58FAE0` | anonymous:no-strings | pure-helper |  |
| 0058fb20 | `sub_58FB20` | anonymous:no-strings | pure-helper | ->58f400,58f400 |
| 00590050 | `sub_590050` | anonymous:no-strings | pure-helper | ->590084,590300 |
| 005900e0 | `sub_5900E0` | anonymous:no-strings | pure-helper | ->59014b,583300 |
| 00590230 | `sub_590230` | anonymous:no-strings | pure-helper | ->42b100,412660 |
| 005905b8 | `nullsub_72` | anonymous:no-strings | pure-helper | ->412660 |
| 00590770 | `sub_590770` | anonymous:no-strings | pure-helper |  |
| 005907e0 | `sub_5907E0` | anonymous:no-strings | pure-helper | ->59081a,5908d1 |
| 00590bb0 | `sub_590BB0` | anonymous:no-strings | pure-helper | ->590be0 |
| 00590be0 | `sub_590BE0` | anonymous:no-strings | pure-helper | ->42b260 |
| 00590cc0 | `sub_590CC0` | anonymous:no-strings | pure-helper | ->58b790,58b790 |
| 00591220 | `sub_591220` | anonymous:no-strings | pure-helper |  |
| 005912b0 | `sub_5912B0` | anonymous:no-strings | pure-helper |  |
| 005912f0 | `sub_5912F0` | anonymous:no-strings | pure-helper | ->5913de,5913fb |
| 00591f70 | `sub_591F70` | anonymous:no-strings | pure-helper |  |
| 00591f90 | `?do_is@?$ctype@_W@std@@MBEPB_WPB_W0PAF@Z` | library:std | library |  |
| 00591fb0 | `sub_591FB0` | anonymous:no-strings | pure-helper |  |
| 00591ff0 | `sub_591FF0` | anonymous:no-strings | pure-helper |  |
| 00592030 | `sub_592030` | anonymous:no-strings | pure-helper |  |
| 005920a0 | `sub_5920A0` | anonymous:no-strings | pure-helper |  |
| 005922e0 | `sub_5922E0` | anonymous:no-strings | pure-helper |  |
| 00592330 | `sub_592330` | anonymous:no-strings | pure-helper |  |
| 005923c0 | `sub_5923C0` | anonymous:no-strings | pure-helper |  |
| 005923f0 | `sub_5923F0` | anonymous:no-strings | pure-helper |  |
| 00592420 | `sub_592420` | anonymous:other-strings | pure-helper | ->5cc4e0,599fa0 |
| 005924b0 | `sub_5924B0` | anonymous:no-strings | pure-helper | ->42b260 |
| 005924f0 | `sub_5924F0` | anonymous:no-strings | pure-helper | ->42b260 |
| 00592530 | `sub_592530` | anonymous:other-strings | pure-helper | ->5cc430,599eb0 |
| 005925d0 | `sub_5925D0` | anonymous:other-strings | pure-helper |  |
| 00592640 | `sub_592640` | anonymous:no-strings | pure-helper |  |
| 00592650 | `sub_592650` | anonymous:no-strings | pure-helper | ->58e130,58e190 |
| 005926c0 | `sub_5926C0` | anonymous:no-strings | pure-helper | ->58d980 |
| 005926f0 | `sub_5926F0` | anonymous:no-strings | pure-helper |  |
| 00592740 | `sub_592740` | anonymous:no-strings | pure-helper |  |
| 00592760 | `sub_592760` | anonymous:no-strings | pure-helper |  |
| 005927b0 | `sub_5927B0` | anonymous:no-strings | pure-helper | ->592330 |
| 005928c0 | `sub_5928C0` | anonymous:other-strings | pure-helper | ->58c180,5cdf00 |
| 00592da0 | `sub_592DA0` | anonymous:other-strings | pure-helper | ->592dd0,58c310 |
| 00592fe0 | `sub_592FE0` | anonymous:no-strings | pure-helper |  |
| 00593010 | `sub_593010` | anonymous:no-strings | pure-helper |  |
| 005930c0 | `sub_5930C0` | anonymous:other-strings | pure-helper | ->593118,58c8c0 |
| 00593b00 | `sub_593B00` | anonymous:no-strings | pure-helper | ->58c540,593bca |
| 00593d00 | `sub_593D00` | anonymous:no-strings | pure-helper |  |
| 00593d50 | `sub_593D50` | anonymous:no-strings | pure-helper |  |
| 00593da0 | `sub_593DA0` | anonymous:no-strings | pure-helper |  |
| 00593dc0 | `sub_593DC0` | anonymous:no-strings | pure-helper | ->593e7c,593e7a |
| 00594100 | `sub_594100` | anonymous:no-strings | pure-helper | ->5941e6,597bf0 |
| 005942a0 | `sub_5942A0` | anonymous:no-strings | pure-helper | ->5943ac,5942a0 |
| 00594530 | `sub_594530` | anonymous:no-strings | pure-helper | ->594567,594569 |
| 00594590 | `sub_594590` | anonymous:no-strings | pure-helper | ->594530,58c440 |
| 005948f0 | `sub_5948F0` | anonymous:no-strings | pure-helper | ->58c440,58c440 |
| 00594e10 | `sub_594E10` | anonymous:no-strings | pure-helper | ->5948f0,5948f0 |
| 00594f30 | `sub_594F30` | anonymous:no-strings | pure-helper | ->594f6b,594f6b |
| 00595070 | `sub_595070` | anonymous:no-strings | pure-helper |  |
| 00595080 | `sub_595080` | anonymous:no-strings | pure-helper | ->5950a0 |
| 005950a0 | `sub_5950A0` | anonymous:no-strings | pure-helper | ->5951af,5950a0 |
| 005951e0 | `sub_5951E0` | anonymous:no-strings | pure-helper | ->595467,5951e0 |
| 005957c0 | `sub_5957C0` | anonymous:no-strings | pure-helper | ->595480 |
| 00595860 | `sub_595860` | anonymous:other-strings | pure-helper | ->5951e0,595a18 |
| 00595f30 | `sub_595F30` | anonymous:no-strings | pure-helper | ->4117a0,4117a0 |
| 005961d0 | `sub_5961D0` | anonymous:no-strings | pure-helper | ->596226,596224 |
| 00596240 | `sub_596240` | anonymous:no-strings | pure-helper | ->5962e5,5962e3 |
| 005963f0 | `sub_5963F0` | anonymous:no-strings | pure-helper | ->596486,596484 |
| 005965c0 | `sub_5965C0` | anonymous:no-strings | pure-helper | ->57ab50,596639 |
| 005967f0 | `sub_5967F0` | anonymous:no-strings | pure-helper | ->596832,5cde20 |
| 005968b0 | `sub_5968B0` | anonymous:no-strings | pure-helper | ->594c90,5967f0 |
| 00596c20 | `sub_596C20` | anonymous:no-strings | pure-helper | ->594b00,5967f0 |
| 00596d30 | `sub_596D30` | anonymous:no-strings | pure-helper | ->5977b2,5c9ec0 |
| 00597970 | `sub_597970` | anonymous:no-strings | pure-helper | ->597a0b,597a0b |
| 00597ed0 | `sub_597ED0` | anonymous:no-strings | pure-helper | ->5cc150 |
| 00597f20 | `sub_597F20` | anonymous:no-strings | pure-helper | ->5987f0,5cb890 |
| 00598510 | `sub_598510` | anonymous:no-strings | pure-helper | ->598549,598300 |
| 00598600 | `sub_598600` | anonymous:no-strings | pure-helper | ->5987f0 |
| 005986c0 | `sub_5986C0` | anonymous:no-strings | pure-helper | ->59ae80,583300 |
| 005987b0 | `sub_5987B0` | anonymous:no-strings | pure-helper | ->598827 |
| 00598870 | `sub_598870` | anonymous:no-strings | pure-helper | ->594c90,594b00 |
| 00598f00 | `sub_598F00` | anonymous:no-strings | pure-helper | ->598f47,598f47 |
| 00599280 | `sub_599280` | anonymous:no-strings | pure-helper | ->5cccd0 |
| 00599350 | `sub_599350` | anonymous:no-strings | pure-helper | ->594770,594770 |
| 00599400 | `sub_599400` | anonymous:no-strings | pure-helper |  |
| 00599450 | `sub_599450` | anonymous:no-strings | pure-helper |  |
| 00599490 | `sub_599490` | anonymous:no-strings | pure-helper |  |
| 005994c0 | `sub_5994C0` | anonymous:no-strings | pure-helper |  |
| 005994e0 | `sub_5994E0` | anonymous:no-strings | pure-helper | ->599600 |
| 00599520 | `sub_599520` | anonymous:no-strings | pure-helper |  |
| 00599560 | `sub_599560` | anonymous:no-strings | pure-helper |  |
| 005995a0 | `sub_5995A0` | anonymous:no-strings | pure-helper | ->599600 |
| 005995d0 | `sub_5995D0` | anonymous:no-strings | pure-helper |  |
| 00599600 | `sub_599600` | anonymous:no-strings | pure-helper | ->599638,599636 |
| 00599978 | `sub_599978` | anonymous:no-strings | pure-helper |  |
| 0059997e | `sub_59997E` | anonymous:no-strings | pure-helper | ->592600,599750 |
| 00599eb0 | `sub_599EB0` | anonymous:no-strings | pure-helper |  |
| 00599f30 | `sub_599F30` | anonymous:no-strings | pure-helper | ->599fa0 |
| 0059a010 | `sub_59A010` | anonymous:no-strings | pure-helper |  |
| 0059a040 | `sub_59A040` | anonymous:no-strings | pure-helper | ->599fa0 |
| 0059a0b0 | `sub_59A0B0` | anonymous:no-strings | pure-helper | ->4af9d0,4af9d0 |
| 0059a170 | `sub_59A170` | anonymous:no-strings | pure-helper |  |
| 0059a1b0 | `sub_59A1B0` | anonymous:no-strings | pure-helper |  |
| 0059a1f0 | `sub_59A1F0` | anonymous:other-strings | pure-helper | ->59b4d0,59a35c |
| 0059b020 | `sub_59B020` | anonymous:no-strings | pure-helper | ->59b0bd,59b1c4 |
| 0059b3c0 | `sub_59B3C0` | anonymous:no-strings | pure-helper |  |
| 0059b440 | `sub_59B440` | anonymous:no-strings | pure-helper |  |
| 0059b4d0 | `sub_59B4D0` | anonymous:no-strings | pure-helper | ->599600,59b5b0 |
| 0059b540 | `sub_59B540` | anonymous:no-strings | pure-helper |  |
| 0059b5b0 | `sub_59B5B0` | anonymous:no-strings | pure-helper | ->599600,599600 |
| 0059b8d0 | `sub_59B8D0` | anonymous:no-strings | pure-helper | ->59bdd0 |
| 0059b930 | `sub_59B930` | anonymous:no-strings | pure-helper | ->463090,59ca40 |
| 0059c000 | `sub_59C000` | anonymous:no-strings | pure-helper | ->42b100,42b260 |
| 0059c5d0 | `sub_59C5D0` | anonymous:no-strings | pure-helper | ->599600,599600 |
| 0059c820 | `sub_59C820` | anonymous:no-strings | pure-helper |  |
| 0059c890 | `sub_59C890` | anonymous:other-strings | pure-helper | ->59c8c9,59c8c9 |
| 0059d400 | `sub_59D400` | anonymous:no-strings | pure-helper | ->5a0310,59d42d |
| 0059d830 | `sub_59D830` | anonymous:no-strings | pure-helper | ->59d857,59d857 |
| 0059dbc0 | `sub_59DBC0` | anonymous:no-strings | pure-helper | ->5a0150,59dbea |
| 0059de80 | `sub_59DE80` | anonymous:no-strings | pure-helper |  |
| 0059df70 | `sub_59DF70` | anonymous:no-strings | pure-helper | ->599600,599600 |
| 0059e160 | `sub_59E160` | anonymous:no-strings | pure-helper |  |
| 0059e1a0 | `sub_59E1A0` | anonymous:no-strings | pure-helper | ->59c890 |
| 0059e1f0 | `sub_59E1F0` | anonymous:no-strings | pure-helper | ->59e3c4,4642e0 |
| 0059efa0 | `sub_59EFA0` | anonymous:no-strings | pure-helper | ->59efd4,5948f0 |
| 0059fa90 | `sub_59FA90` | anonymous:no-strings | pure-helper | ->59fadd,59fadb |
| 005a04e0 | `sub_5A04E0` | anonymous:no-strings | pure-helper | ->463e50 |
| 005a0540 | `sub_5A0540` | anonymous:no-strings | pure-helper | ->463d30,5a4430 |
| 005a05b0 | `sub_5A05B0` | anonymous:no-strings | pure-helper | ->463e50,463d30 |
| 005a0730 | `sub_5A0730` | anonymous:no-strings | pure-helper | ->5a4660,5a0b20 |
| 005a08c0 | `sub_5A08C0` | anonymous:no-strings | pure-helper | ->59e1a0,59e1a0 |
| 005a09c0 | `sub_5A09C0` | anonymous:no-strings | pure-helper | ->59c890,59e1a0 |
| 005a0c80 | `sub_5A0C80` | anonymous:no-strings | pure-helper | ->5a2d20,463d30 |
| 005a1030 | `sub_5A1030` | anonymous:no-strings | pure-helper | ->5a3980,5a11df |
| 005a1640 | `sub_5A1640` | anonymous:no-strings | pure-helper | ->5a16ab,5a3f60 |
| 005a1940 | `sub_5A1940` | anonymous:no-strings | pure-helper | ->59efa0,5a19b5 |
| 005a1cb0 | `sub_5A1CB0` | anonymous:no-strings | pure-helper | ->5a3d60,463e50 |
| 005a1e70 | `sub_5A1E70` | anonymous:no-strings | pure-helper | ->5a1ea8,5a1ea6 |
| 005a2120 | `sub_5A2120` | anonymous:no-strings | pure-helper | ->599490,5a21b6 |
| 005a2d20 | `sub_5A2D20` | anonymous:no-strings | pure-helper | ->463e50,5a2ec0 |
| 005a2e70 | `sub_5A2E70` | anonymous:no-strings | pure-helper | ->5a2f20,5a4560 |
| 005a2ec0 | `sub_5A2EC0` | anonymous:no-strings | pure-helper | ->5a2fe0,5a45b0 |
| 005a30a0 | `sub_5A30A0` | anonymous:no-strings | pure-helper | ->5a4c50,5a3560 |
| 005a32e0 | `sub_5A32E0` | anonymous:no-strings | pure-helper | ->5a48c0,59e1a0 |
| 005a3530 | `sub_5A3530` | anonymous:no-strings | pure-helper | ->465f60,59ca40 |
| 005a3560 | `sub_5A3560` | anonymous:no-strings | pure-helper | ->5a35c5,5a3646 |
| 005a3670 | `sub_5A3670` | anonymous:other-strings | pure-helper | ->5a0b20,5a3710 |
| 005a3f60 | `sub_5A3F60` | anonymous:no-strings | pure-helper | ->599600,5a3fad |
| 005a3ff0 | `sub_5A3FF0` | anonymous:no-strings | pure-helper | ->5a4006,5a40a6 |
| 005a45b0 | `sub_5A45B0` | anonymous:no-strings | pure-helper |  |
| 005a4660 | `sub_5A4660` | anonymous:no-strings | pure-helper | ->5a46c6,5a46c6 |
| 005a4740 | `sub_5A4740` | anonymous:no-strings | pure-helper | ->5a4660,462c00 |
| 005a4760 | `sub_5A4760` | anonymous:no-strings | pure-helper | ->59e1a0,59e1a0 |
| 005a48c0 | `sub_5A48C0` | anonymous:no-strings | pure-helper |  |
| 005a4930 | `sub_5A4930` | anonymous:no-strings | pure-helper | ->5a49ad,5a49ed |
| 005a4bb0 | `sub_5A4BB0` | anonymous:no-strings | pure-helper | ->5a4bd7,5a4c0c |
| 005a4c50 | `sub_5A4C50` | anonymous:no-strings | pure-helper | ->5a4c97,5a4cf6 |
| 005a4d80 | `sub_5A4D80` | anonymous:no-strings | pure-helper | ->5a4e6a,5a4e6a |
| 005a53c0 | `sub_5A53C0` | anonymous:no-strings | pure-helper | ->4551d0,583300 |
| 005a5440 | `sub_5A5440` | anonymous:no-strings | ui-window | IAT:DestroyWindow,GetClientRect; ->5a5824,5a5668 |
| 005a5f90 | `sub_5A5F90` | anonymous:no-strings | pure-helper | IAT:DestroyWindow |
| 005a5fc0 | `sub_5A5FC0` | anonymous:no-strings | pure-helper |  |
| 005a6000 | `sub_5A6000` | anonymous:no-strings | pure-helper |  |
| 005a6010 | `sub_5A6010` | anonymous:no-strings | pure-helper | ->5a5440,5a9040 |
| 005a6070 | `sub_5A6070` | anonymous:no-strings | pure-helper | IAT:DestroyMenu |
| 005a60b0 | `sub_5A60B0` | anonymous:no-strings | pure-helper | ->5a6126,5b0ef0 |
| 005a61f0 | `sub_5A61F0` | anonymous:other-strings | ui-window | IAT:DestroyWindow,GetWindowRect,MonitorFromPoint; ->5a6ff0,5a6ff0 |
| 005a7990 | `sub_5A7990` | anonymous:no-strings | pure-helper | IAT:DestroyWindow; ->5a6f20 |
| 005a79d0 | `sub_5A79D0` | anonymous:no-strings | pure-helper | ->5b98c0,5d0f10 |
| 005a7b30 | `sub_5A7B30` | anonymous:other-strings | pure-helper | ->5cef40 |
| 005a7bb0 | `sub_5A7BB0` | anonymous:other-strings | pure-helper | ->5cee80,5a7c48 |
| 005a7f50 | `sub_5A7F50` | anonymous:no-strings | ui-window | IAT:InvalidateRect; ->5d1210,5a6820 |
| 005a8e08 | `sub_5A8E08` | anonymous:no-strings | pure-helper | ->5a6010 |
| 005a8e20 | `sub_5A8E20` | anonymous:no-strings | pure-helper | ->4c16b0,5a9011 |
| 005a9040 | `sub_5A9040` | anonymous:no-strings | pure-helper | IAT:DestroyWindow; ->42b260,5a9195 |
| 005a96a0 | `sub_5A96A0` | anonymous:no-strings | pure-helper | ->413550 |
| 005a9720 | `sub_5A9720` | anonymous:no-strings | pure-helper | IAT:DestroyWindow; ->5d3360,5a980f |
| 005a9ab0 | `sub_5A9AB0` | anonymous:no-strings | pure-helper | ->5a9c00,5a9ac0 |
| 005aa5c0 | `sub_5AA5C0` | anonymous:no-strings | pure-helper |  |
| 005aa630 | `sub_5AA630` | anonymous:other-strings | pure-helper | IAT:LoadLibraryA; ->5aa6f2,413550 |
| 005aa900 | `sub_5AA900` | anonymous:no-strings | pure-helper | ->5aa900,5aa900 |
| 005aac18 | `nullsub_75` | anonymous:no-strings | pure-helper | ->5aa900,412660 |
| 005ab010 | `sub_5AB010` | anonymous:no-strings | pure-helper |  |
| 005ab090 | `sub_5AB090` | anonymous:other-strings | pure-helper | ->413550,58eb80 |
| 005ab630 | `sub_5AB630` | anonymous:no-strings | pure-helper | ->5ab6e0 |
| 005ab6e0 | `sub_5AB6E0` | anonymous:other-strings | pure-helper | ->598740,5abda0 |
| 005ab850 | `sub_5AB850` | anonymous:no-strings | pure-helper |  |
| 005ab870 | `sub_5AB870` | anonymous:other-strings | pure-helper | ->4c70e0,5c9b40 |
| 005abda0 | `sub_5ABDA0` | anonymous:no-strings | pure-helper |  |
| 005abf30 | `sub_5ABF30` | anonymous:no-strings | pure-helper | ->588360,588360 |
| 005ac0b0 | `sub_5AC0B0` | anonymous:no-strings | pure-helper | ->5abda0,5abf30 |
| 005ac120 | `sub_5AC120` | anonymous:no-strings | pure-helper | ->5afaa0,5ac0b0 |
| 005ac140 | `sub_5AC140` | anonymous:no-strings | pure-helper | ->57ad80,5d0770 |
| 005ac1e0 | `sub_5AC1E0` | anonymous:no-strings | ui-window | IAT:GetClientRect |
| 005ac340 | `sub_5AC340` | anonymous:no-strings | pure-helper | ->5ac140,57ad80 |
| 005ac820 | `sub_5AC820` | anonymous:no-strings | pure-helper | ->5ac140,57ad80 |
| 005ac900 | `sub_5AC900` | anonymous:no-strings | pure-helper | ->5ac820 |
| 005ac920 | `sub_5AC920` | anonymous:no-strings | pure-helper |  |
| 005ac980 | `sub_5AC980` | anonymous:no-strings | ui-window | IAT:InvalidateRect; ->5acb03,5acd00 |
| 005ad3f0 | `sub_5AD3F0` | anonymous:no-strings | pure-helper | ->5ad490,5ac3d0 |
| 005ad680 | `sub_5AD680` | anonymous:no-strings | pure-helper | ->5ad4b0,5ac3d0 |
| 005ad9f0 | `sub_5AD9F0` | anonymous:no-strings | pure-helper | ->5ad880,594c90 |
| 005adfb0 | `sub_5ADFB0` | anonymous:no-strings | pure-helper | ->5adfe0 |
| 005adfe0 | `sub_5ADFE0` | anonymous:no-strings | pure-helper | ->594770,57ab00 |
| 005ae670 | `sub_5AE670` | anonymous:no-strings | pure-helper | ->5ac460,5ac460 |
| 005aefb8 | `nullsub_76` | anonymous:no-strings | pure-helper | ->5aefd9,5ac460 |
| 005af850 | `sub_5AF850` | anonymous:no-strings | pure-helper | ->5af898,5af010 |
| 005af8d0 | `sub_5AF8D0` | anonymous:no-strings | pure-helper | ->5af9b0,5af9b0 |
| 005afaa0 | `sub_5AFAA0` | anonymous:no-strings | pure-helper | ->5afadb |
| 005afb40 | `sub_5AFB40` | anonymous:no-strings | pure-helper | ->5d5c80,5d5d70 |
| 005b0110 | `sub_5B0110` | anonymous:other-strings | pure-helper | ->5ade70,57ab50 |
| 005b0a00 | `sub_5B0A00` | anonymous:other-strings | pure-helper | ->57ae70,5b0ab2 |
| 005b2180 | `sub_5B2180` | anonymous:other-strings | pure-helper | ->5951e0,5adf10 |
| 005b27b0 | `sub_5B27B0` | anonymous:no-strings | pure-helper | ->590050,5ad4b0 |
| 005b27f0 | `sub_5B27F0` | anonymous:no-strings | pure-helper | ->5af9b0,595870 |
| 005b2840 | `sub_5B2840` | anonymous:no-strings | pure-helper | ->595c10,5ad880 |
| 005b2cd0 | `sub_5B2CD0` | anonymous:no-strings | pure-helper |  |
| 005b2d70 | `sub_5B2D70` | anonymous:no-strings | pure-helper |  |
| 005b2d90 | `sub_5B2D90` | anonymous:no-strings | pure-helper | ->5ac5c0,5d0f10 |
| 005b41d0 | `sub_5B41D0` | anonymous:no-strings | pure-helper | ->5ac5c0,5b4499 |
| 005b5df0 | `sub_5B5DF0` | anonymous:no-strings | pure-helper | ->5b5edd,5b5edd |
| 005b6f40 | `sub_5B6F40` | anonymous:no-strings | pure-helper | ->5b5760,5b5760 |
| 005b8230 | `sub_5B8230` | anonymous:no-strings | pure-helper | ->596d60,5ad880 |
| 005b8b00 | `sub_5B8B00` | anonymous:no-strings | pure-helper | ->5adfe0,5b8b43 |
| 005b8bd0 | `sub_5B8BD0` | anonymous:no-strings | pure-helper | ->588790,588790 |
| 005b92a8 | `nullsub_79` | anonymous:no-strings | pure-helper | IAT:GetDoubleClickTime; ->58fc20,5ad4b0 |
| 005ba470 | `sub_5BA470` | anonymous:no-strings | pure-helper | ->5ba4b4,5ba4b4 |
| 005ba7c0 | `sub_5BA7C0` | anonymous:no-strings | pure-helper | ->5b3270,5ba86e |
| 005bb890 | `sub_5BB890` | anonymous:no-strings | pure-helper | ->5bb600,5b2f00 |
| 005bb8f0 | `sub_5BB8F0` | anonymous:no-strings | pure-helper | ->5acd00,5bb990 |
| 005bc0a0 | `sub_5BC0A0` | anonymous:no-strings | pure-helper | ->594150,5bc0a0 |
| 005bc160 | `sub_5BC160` | anonymous:other-strings | pure-helper | ->5942a0,594150 |
| 005bcc00 | `sub_5BCC00` | anonymous:no-strings | pure-helper |  |
| 005bcc20 | `sub_5BCC20` | anonymous:no-strings | pure-helper | ->57ad80,5d5c80 |
| 005c1f70 | `sub_5C1F70` | anonymous:no-strings | pure-helper | ->5c2280,590240 |
| 005c2030 | `sub_5C2030` | anonymous:no-strings | pure-helper | ->43c0b0,5c23f0 |
| 005c20e0 | `sub_5C20E0` | anonymous:no-strings | pure-helper | ->5c2151,5c216f |
| 005c3370 | `sub_5C3370` | anonymous:no-strings | pure-helper | ->5c34c8 |
| 005c3661 | `sub_5C3661` | anonymous:no-strings | pure-helper | ->5ab630 |
| 005c3670 | `sub_5C3670` | anonymous:no-strings | pure-helper | ->5c36f0 |
| 005c36a0 | `sub_5C36A0` | anonymous:no-strings | pure-helper | ->5c4b20 |
| 005c36f0 | `sub_5C36F0` | anonymous:no-strings | pure-helper | ->5c376a,5c4b20 |
| 005c4ca0 | `sub_5C4CA0` | anonymous:no-strings | pure-helper | ->5c4cef,5c4cef |
| 005c4e20 | `sub_5C4E20` | anonymous:other-strings | pure-helper | ->5c5300,5c4f20 |
| 005c5570 | `sub_5C5570` | anonymous:no-strings | pure-helper | ->5c55a0 |
| 005c55a0 | `sub_5C55A0` | anonymous:other-strings | pure-helper |  |
| 005c5600 | `sub_5C5600` | anonymous:no-strings | pure-helper | ->5c5830,5c5830 |
| 005c56a0 | `sub_5C56A0` | anonymous:no-strings | pure-helper | ->5c56f1,5c572e |
| 005c5830 | `sub_5C5830` | anonymous:no-strings | pure-helper | ->5c5830,5c5b10 |
| 005c5ae0 | `sub_5C5AE0` | anonymous:no-strings | pure-helper |  |
| 005c5b10 | `sub_5C5B10` | library:stl | library | ->5c5b66,5c5b66 |
| 005c5ec0 | `sub_5C5EC0` | anonymous:no-strings | pure-helper |  |
| 005c5f40 | `sub_5C5F40` | anonymous:no-strings | pure-helper | ->5c6070,42b260 |
| 005c5fd0 | `sub_5C5FD0` | anonymous:no-strings | pure-helper | ->5c6070,42b260 |
| 005c6070 | `sub_5C6070` | anonymous:no-strings | pure-helper | ->5c6a80,5c6a80 |
| 005c6110 | `sub_5C6110` | anonymous:no-strings | pure-helper |  |
| 005c6130 | `sub_5C6130` | anonymous:no-strings | pure-helper | ->5c6165,5c61c9 |
| 005c61e0 | `sub_5C61E0` | anonymous:no-strings | pure-helper | ->5c6180,5c67d0 |
| 005c6210 | `sub_5C6210` | anonymous:no-strings | pure-helper | ->5c6130,5c6130 |
| 005c6270 | `sub_5C6270` | anonymous:no-strings | pure-helper | ->5c6f10 |
| 005c62a0 | `sub_5C62A0` | anonymous:no-strings | pure-helper | ->5c7060 |
| 005c62d0 | `sub_5C62D0` | anonymous:no-strings | pure-helper | ->5c6309,5c6316 |
| 005c6440 | `sub_5C6440` | anonymous:no-strings | pure-helper | ->5c6497,5c6497 |
| 005c6500 | `sub_5C6500` | anonymous:no-strings | pure-helper | ->5c6950 |
| 005c6520 | `sub_5C6520` | anonymous:no-strings | pure-helper | ->5c6c60,5c6950 |
| 005c6660 | `sub_5C6660` | anonymous:no-strings | pure-helper | ->58de30 |
| 005c66c0 | `sub_5C66C0` | anonymous:no-strings | pure-helper | ->5c6c60,58de30 |
| 005c6750 | `sub_5C6750` | anonymous:no-strings | pure-helper | ->58de30,5c6794 |
| 005c67d0 | `sub_5C67D0` | anonymous:no-strings | pure-helper | ->58de30 |
| 005c6830 | `sub_5C6830` | anonymous:no-strings | pure-helper | ->5c685a,5c6c60 |
| 005c68c0 | `sub_5C68C0` | anonymous:no-strings | pure-helper | ->5c6070,5c6070 |
| 005c68f0 | `sub_5C68F0` | anonymous:no-strings | pure-helper |  |
| 005c6950 | `sub_5C6950` | anonymous:no-strings | pure-helper | ->58de30,5c6987 |
| 005c6a10 | `sub_5C6A10` | anonymous:no-strings | pure-helper | ->42b260,42b260 |
| 005c6a80 | `sub_5C6A80` | anonymous:no-strings | pure-helper | ->42b260,42b260 |
| 005c6c30 | `sub_5C6C30` | anonymous:no-strings | pure-helper | ->5c7390 |
| 005c6c60 | `sub_5C6C60` | anonymous:no-strings | pure-helper | ->5c78a0,5c6a80 |
| 005c6f10 | `sub_5C6F10` | anonymous:no-strings | pure-helper | ->58de30,5c6fb0 |
| 005c7060 | `sub_5C7060` | anonymous:other-strings | pure-helper | ->5c62d0,58dfa0 |
| 005c7390 | `sub_5C7390` | anonymous:no-strings | pure-helper |  |
| 005c7400 | `sub_5C7400` | anonymous:no-strings | pure-helper | ->5c7570,5c7640 |
| 005c74a0 | `sub_5C74A0` | anonymous:no-strings | pure-helper | ->42b260,5c7570 |
| 005c7570 | `sub_5C7570` | anonymous:other-strings | pure-helper | ->5c7640,5c7700 |
| 005c7640 | `sub_5C7640` | anonymous:no-strings | pure-helper | ->5c7737,5c776d |
| 005c77d0 | `sub_5C77D0` | anonymous:no-strings | pure-helper |  |
| 005c78a0 | `sub_5C78A0` | anonymous:no-strings | pure-helper | ->5c79f0,5c74a0 |
| 005c79f0 | `sub_5C79F0` | anonymous:no-strings | pure-helper | ->58e220 |
| 005c7a90 | `sub_5C7A90` | anonymous:no-strings | pure-helper | ->58de30,5c7ac8 |
| 005c7d00 | `sub_5C7D00` | anonymous:no-strings | pure-helper | ->5c7e70 |
| 005c7de0 | `sub_5C7DE0` | anonymous:no-strings | pure-helper | ->5c7e10 |
| 005c7e10 | `sub_5C7E10` | anonymous:no-strings | pure-helper | ->5c7fa0,5c99b0 |
| 005c7e70 | `sub_5C7E70` | anonymous:no-strings | pure-helper | ->5c7fa0,5c7eaa |
| 005c7fa0 | `sub_5C7FA0` | anonymous:no-strings | pure-helper | ->5c99b0 |
| 005c8020 | `sub_5C8020` | anonymous:no-strings | pure-helper |  |
| 005c8050 | `sub_5C8050` | anonymous:no-strings | pure-helper | ->5c8082,5c8082 |
| 005c8210 | `sub_5C8210` | anonymous:no-strings | pure-helper |  |
| 005c8250 | `sub_5C8250` | anonymous:no-strings | pure-helper |  |
| 005c8270 | `sub_5C8270` | anonymous:no-strings | pure-helper |  |
| 005c82e0 | `sub_5C82E0` | anonymous:no-strings | pure-helper |  |
| 005c82f0 | `sub_5C82F0` | anonymous:no-strings | pure-helper |  |
| 005c8300 | `sub_5C8300` | anonymous:no-strings | pure-helper |  |
| 005c8310 | `sub_5C8310` | anonymous:no-strings | pure-helper |  |
| 005c8330 | `sub_5C8330` | anonymous:no-strings | pure-helper |  |
| 005c8350 | `sub_5C8350` | anonymous:no-strings | pure-helper | ->583360 |
| 005c83c0 | `sub_5C83C0` | anonymous:no-strings | pure-helper | ->5c83f0 |
| 005c8490 | `sub_5C8490` | anonymous:no-strings | pure-helper | ->5c8529,5c8529 |
| 005c8970 | `sub_5C8970` | anonymous:no-strings | pure-helper | ->4c15f0,591540 |
| 005c8dd0 | `sub_5C8DD0` | anonymous:no-strings | pure-helper | ->58baf0,5c8f15 |
| 005c9130 | `sub_5C9130` | anonymous:no-strings | pure-helper | ->5c91a0,5ca4a0 |
| 005c91a0 | `sub_5C91A0` | anonymous:no-strings | pure-helper |  |
| 005c9200 | `sub_5C9200` | anonymous:no-strings | pure-helper | ->5c91a0,5c9bd0 |
| 005c9660 | `sub_5C9660` | anonymous:no-strings | pure-helper | ->5ca4a0,5ca4a0 |
| 005c9980 | `sub_5C9980` | anonymous:no-strings | pure-helper |  |
| 005c99b0 | `sub_5C99B0` | anonymous:no-strings | pure-helper |  |
| 005c9ac0 | `sub_5C9AC0` | anonymous:no-strings | pure-helper | ->5ca4a0,5c9c53 |
| 005ca500 | `??$construct_at@D$$V$0A@@std@@YAPADQAD@Z` | library:std | library |  |
| 005ca510 | `sub_5CA510` | anonymous:no-strings | pure-helper | ->437780,413550 |
| 005ca840 | `sub_5CA840` | library:stl | library | ->5ca893,5ca893 |
| 005caac0 | `sub_5CAAC0` | anonymous:no-strings | pure-helper | ->5cab3f |
| 005cabb0 | `sub_5CABB0` | anonymous:no-strings | pure-helper | ->5cacf0,5cac82 |
| 005cacf0 | `sub_5CACF0` | anonymous:no-strings | pure-helper | ->412930,5cad6f |
| 005caec0 | `sub_5CAEC0` | anonymous:no-strings | pure-helper | ->5cc1b0,42b260 |
| 005caf50 | `sub_5CAF50` | anonymous:no-strings | pure-helper | ->5cc4e0 |
| 005caf60 | `sub_5CAF60` | anonymous:no-strings | pure-helper | ->5cc590,5cc660 |
| 005cb000 | `sub_5CB000` | anonymous:no-strings | pure-helper | ->5cb0b0,5cc4e0 |
| 005cb0b0 | `sub_5CB0B0` | anonymous:no-strings | pure-helper | ->5cb0d6,5cb118 |
| 005cb430 | `sub_5CB430` | anonymous:no-strings | pure-helper | ->42b260,5cb45b |
| 005cb480 | `sub_5CB480` | anonymous:no-strings | pure-helper | ->5cb4b4,5cb4b4 |
| 005cb500 | `sub_5CB500` | anonymous:no-strings | pure-helper | ->5cb52a,58e3f0 |
| 005cb5b0 | `sub_5CB5B0` | anonymous:no-strings | pure-helper | ->5cc150,5cb5ef |
| 005cb630 | `sub_5CB630` | anonymous:no-strings | pure-helper | ->58e3f0 |
| 005cb650 | `sub_5CB650` | anonymous:no-strings | pure-helper | ->5cc430 |
| 005cb660 | `sub_5CB660` | anonymous:no-strings | pure-helper | ->5cc0b0,5c7570 |
| 005cb700 | `sub_5CB700` | anonymous:no-strings | pure-helper | ->5cb731,5cc430 |
| 005cb760 | `sub_5CB760` | anonymous:no-strings | pure-helper | ->5cb795 |
| 005cb7d0 | `sub_5CB7D0` | anonymous:no-strings | pure-helper | ->5cb805 |
| 005cb830 | `sub_5CB830` | anonymous:no-strings | pure-helper | ->5cb865 |
| 005cb890 | `sub_5CB890` | anonymous:no-strings | pure-helper | ->5cb8bf,5cb760 |
| 005cbd20 | `sub_5CBD20` | anonymous:no-strings | pure-helper | ->5cbd55 |
| 005cbd80 | `sub_5CBD80` | anonymous:no-strings | pure-helper | ->5cc1b0 |
| 005cbd90 | `sub_5CBD90` | anonymous:no-strings | pure-helper | ->5cc000,5cc270 |
| 005cbe40 | `sub_5CBE40` | anonymous:no-strings | pure-helper | ->5cbe66,42b260 |
| 005cbea0 | `sub_5CBEA0` | anonymous:no-strings | pure-helper | ->5cc000,5cbed1 |
| 005cc0b0 | `sub_5CC0B0` | anonymous:no-strings | pure-helper | ->5c7570,5c7640 |
| 005cc120 | `sub_5CC120` | anonymous:no-strings | pure-helper |  |
| 005cc150 | `sub_5CC150` | anonymous:no-strings | pure-helper | ->58e480,58e4f0 |
| 005cc1b0 | `sub_5CC1B0` | anonymous:no-strings | pure-helper | ->42b260,5cc720 |
| 005cc270 | `sub_5CC270` | anonymous:other-strings | pure-helper | ->5cc340,5cc7c0 |
| 005cc430 | `sub_5CC430` | anonymous:no-strings | pure-helper | ->599eb0,5cc4a0 |
| 005cc4e0 | `sub_5CC4E0` | anonymous:no-strings | pure-helper | ->599fa0,599f30 |
| 005cc590 | `sub_5CC590` | anonymous:other-strings | pure-helper | ->5cc660,5cc890 |
| 005cc660 | `sub_5CC660` | anonymous:no-strings | pure-helper | ->599fa0,599fa0 |
| 005cc720 | `sub_5CC720` | anonymous:no-strings | pure-helper | ->5cc780 |
| 005cc780 | `sub_5CC780` | anonymous:no-strings | pure-helper | ->42b260,5cc7f7 |
| 005cc960 | `sub_5CC960` | anonymous:no-strings | pure-helper | ->5cc780 |
| 005cc9d0 | `sub_5CC9D0` | anonymous:no-strings | pure-helper | ->599fa0,5ccaa8 |
| 005cccd0 | `sub_5CCCD0` | anonymous:other-strings | pure-helper | ->5ccf48,5ccf48 |
| 005cd9a0 | `sub_5CD9A0` | anonymous:no-strings | pure-helper | ->5cccd0,5cda90 |
| 005cdf80 | `sub_5CDF80` | anonymous:no-strings | pure-helper |  |
| 005cdfb0 | `sub_5CDFB0` | anonymous:no-strings | pure-helper |  |
| 005cdfe0 | `sub_5CDFE0` | anonymous:no-strings | pure-helper |  |
| 005cdff0 | `sub_5CDFF0` | anonymous:no-strings | pure-helper |  |
| 005ce000 | `sub_5CE000` | anonymous:no-strings | pure-helper |  |
| 005ce010 | `sub_5CE010` | anonymous:no-strings | pure-helper |  |
| 005ce020 | `sub_5CE020` | anonymous:no-strings | pure-helper |  |
| 005ce040 | `sub_5CE040` | anonymous:no-strings | pure-helper | ->58de30,5ce076 |
| 005ce090 | `sub_5CE090` | anonymous:no-strings | pure-helper | ->58de30,5ce0c5 |
| 005ce0e0 | `sub_5CE0E0` | anonymous:no-strings | pure-helper | ->58de30 |
| 005ce130 | `sub_5CE130` | anonymous:no-strings | pure-helper | ->5ce15b |
| 005ce170 | `sub_5CE170` | anonymous:no-strings | pure-helper | ->5ce19c,5ce19c |
| 005ce1b0 | `sub_5CE1B0` | anonymous:no-strings | pure-helper | ->42b260,42b260 |
| 005ce230 | `sub_5CE230` | anonymous:no-strings | pure-helper |  |
| 005ce2b0 | `sub_5CE2B0` | anonymous:no-strings | pure-helper | ->5cea40,5ce9c0 |
| 005ce3f0 | `sub_5CE3F0` | anonymous:no-strings | pure-helper | ->5ce4bd,5ce558 |
| 005ce6c0 | `sub_5CE6C0` | anonymous:no-strings | pure-helper | ->58de30 |
| 005ce740 | `sub_5CE740` | anonymous:no-strings | pure-helper | ->58de30,5ce7a5 |
| 005ce7c0 | `sub_5CE7C0` | anonymous:no-strings | pure-helper | ->58de30,5ce826 |
| 005ce840 | `sub_5CE840` | anonymous:no-strings | pure-helper |  |
| 005ce8d0 | `sub_5CE8D0` | anonymous:no-strings | pure-helper | ->5ceaac,5ceb1a |
| 005cee80 | `sub_5CEE80` | anonymous:no-strings | pure-helper | ->4ea060 |
| 005cef10 | `sub_5CEF10` | anonymous:no-strings | pure-helper | ->5cef40 |
| 005cef40 | `sub_5CEF40` | anonymous:no-strings | pure-helper | ->50b100,413550 |
| 005cf250 | `sub_5CF250` | anonymous:other-strings | pure-helper | ->5cf285,5cf250 |
| 005cf720 | `sub_5CF720` | anonymous:no-strings | pure-helper |  |
| 005cf760 | `sub_5CF760` | anonymous:no-strings | pure-helper |  |
| 005cf790 | `sub_5CF790` | anonymous:no-strings | pure-helper | ->5cf7e5 |
| 005cf800 | `sub_5CF800` | anonymous:no-strings | pure-helper |  |
| 005cf870 | `sub_5CF870` | anonymous:no-strings | pure-helper | ->436260,5d1500 |
| 005cfa40 | `sub_5CFA40` | anonymous:other-strings | pure-helper | ->5d1a50,436260 |
| 005d0d60 | `sub_5D0D60` | anonymous:other-strings | pure-helper | IAT:GetSysColor; ->5cabb0,5d0f31 |
| 005d11d0 | `sub_5D11D0` | anonymous:no-strings | pure-helper | ->5d1b20 |
| 005d12e0 | `sub_5D12E0` | anonymous:no-strings | pure-helper | ->5d1640,5d1385 |
| 005d1460 | `sub_5D1460` | anonymous:no-strings | pure-helper | ->5d1730,5d1790 |
| 005d14f0 | `sub_5D14F0` | anonymous:no-strings | pure-helper | ->5d1850,5d18d0 |
| 005d1580 | `sub_5D1580` | anonymous:no-strings | pure-helper |  |
| 005d1640 | `sub_5D1640` | anonymous:no-strings | pure-helper | ->5d1aa0,5d169b |
| 005d16c0 | `sub_5D16C0` | anonymous:no-strings | pure-helper |  |
| 005d1730 | `sub_5D1730` | anonymous:no-strings | pure-helper | ->412660 |
| 005d1850 | `sub_5D1850` | anonymous:no-strings | pure-helper | ->412660 |
| 005d1990 | `sub_5D1990` | anonymous:no-strings | pure-helper |  |
| 005d1a20 | `sub_5D1A20` | anonymous:no-strings | pure-helper |  |
| 005d1a50 | `sub_5D1A50` | anonymous:no-strings | pure-helper | ->5d1a50 |
| 005d1aa0 | `sub_5D1AA0` | anonymous:no-strings | pure-helper | ->5d1af4,5d1af4 |
| 005d2128 | `nullsub_81` | anonymous:no-strings | pure-helper | ->5d1790,583300 |
| 005d26b0 | `sub_5D26B0` | anonymous:no-strings | pure-helper | ->5d33f0 |
| 005d2830 | `sub_5D2830` | anonymous:other-strings | pure-helper | ->5d5090,5d2e60 |
| 005d2de0 | `sub_5D2DE0` | anonymous:no-strings | pure-helper | ->5d2e60 |
| 005d2e20 | `sub_5D2E20` | anonymous:no-strings | pure-helper | ->5d2e60 |
| 005d2e60 | `sub_5D2E60` | anonymous:no-strings | pure-helper |  |
| 005d2ed0 | `sub_5D2ED0` | library:stl | library | ->5d2f26,5d2f26 |
| 005d33f0 | `sub_5D33F0` | anonymous:other-strings | pure-helper | ->5d5090,5d2e60 |
| 005d5090 | `sub_5D5090` | anonymous:no-strings | pure-helper | ->432250,5d535e |
| 005d56b0 | `sub_5D56B0` | anonymous:other-strings | pure-helper | ->5c9f40,5c9bd0 |
| 005d5840 | `sub_5D5840` | anonymous:no-strings | pure-helper | ->5d5870 |
| 005d5870 | `sub_5D5870` | anonymous:other-strings | pure-helper | ->5c9130,5c83f0 |
| 005d5940 | `sub_5D5940` | anonymous:no-strings | pure-helper | ->5d596a,5d59f3 |
| 005d5c80 | `sub_5D5C80` | anonymous:no-strings | pure-helper | ->5c84e0,5d5ef9 |
| 005d7690 | `sub_5D7690` | anonymous:no-strings | pure-helper | ->5d5c80,5d5d70 |
| 005e0270 | `sub_5E0270` | anonymous:no-strings | pure-helper | ->5e02a2 |
| 005e02b0 | `sub_5E02B0` | anonymous:no-strings | pure-helper | ->544180,5441c0 |
| 005e05c0 | `sub_5E05C0` | anonymous:other-strings | pure-helper | ->5e0631,5441c0 |
| 005e1430 | `sub_5E1430` | anonymous:no-strings | pure-helper | ->5e148d |
| 005e1500 | `sub_5E1500` | anonymous:no-strings | pure-helper | ->5e1430 |
| 005e1570 | `sub_5E1570` | anonymous:no-strings | pure-helper |  |
| 005e15b0 | `sub_5E15B0` | anonymous:no-strings | pure-helper | ->5e1570 |
| 005e16a0 | `sub_5E16A0` | anonymous:other-strings | pure-helper | ->5e1430,5e1899 |
| 005e2230 | `sub_5E2230` | anonymous:no-strings | pure-helper | ->5e229b,5e1430 |
| 005e22d0 | `sub_5E22D0` | anonymous:no-strings | pure-helper | ->5e2230,5e2230 |
| 005e2450 | `sub_5E2450` | anonymous:no-strings | pure-helper | ->5e2230 |
| 005e24d0 | `sub_5E24D0` | anonymous:no-strings | pure-helper | ->5e15c0 |
| 005e4580 | `sub_5E4580` | anonymous:no-strings | pure-helper | ->42b260,5e1430 |
| 005e8310 | `sub_5E8310` | anonymous:other-strings | pure-helper | ->5e1430,5e8381 |
| 005f33b0 | `sub_5F33B0` | anonymous:no-strings | pure-helper |  |
| 005f3480 | `sub_5F3480` | anonymous:no-strings | pure-helper |  |
| 005f34a0 | `sub_5F34A0` | anonymous:no-strings | pure-helper |  |
| 005f38a0 | `sub_5F38A0` | anonymous:other-strings | pure-helper |  |
| 005f3a50 | `sub_5F3A50` | anonymous:no-strings | pure-helper | ->5f3a8a,5f3a8a |
| 005f3ad0 | `sub_5F3AD0` | anonymous:other-strings | pure-helper | ->5f33b0,5e22d0 |
| 005f4710 | `sub_5F4710` | anonymous:other-strings | pure-helper | ->5e1430,5e1430 |
| 005f5660 | `sub_5F5660` | anonymous:no-strings | pure-helper | ->5f7050 |
| 005f5690 | `sub_5F5690` | anonymous:no-strings | pure-helper | ->413550,4e9a10 |
| 005f58e0 | `sub_5F58E0` | anonymous:no-strings | pure-helper |  |
| 005f5900 | `unknown_libname_108` | anonymous:no-strings | pure-helper |  |
| 005f59e0 | `sub_5F59E0` | anonymous:other-strings | pure-helper | ->5f7050 |
| 005f5a60 | `sub_5F5A60` | anonymous:other-strings | pure-helper | ->5f6bb0,5f33b0 |
| 005f7050 | `sub_5F7050` | anonymous:other-strings | pure-helper | ->5f7180 |
| 005f7160 | `sub_5F7160` | anonymous:no-strings | pure-helper |  |
| 005f7180 | `sub_5F7180` | anonymous:no-strings | pure-helper | ->5f7180,5f71d0 |
| 005f71d0 | `sub_5F71D0` | anonymous:no-strings | pure-helper | ->5f76e0,413550 |
| 005f76c0 | `sub_5F76C0` | anonymous:no-strings | pure-helper |  |
| 005f76e0 | `sub_5F76E0` | anonymous:no-strings | pure-helper |  |
| 005f7700 | `sub_5F7700` | anonymous:no-strings | pure-helper | ->5f71d0 |
| 005f7720 | `sub_5F7720` | library:stl | library | ->5f7776,5f7776 |
| 005f8360 | `sub_5F8360` | anonymous:no-strings | pure-helper | ->5f9dd0 |
| 005f8490 | `sub_5F8490` | anonymous:no-strings | pure-helper | ->413550,4e9a10 |
| 005f86e0 | `sub_5F86E0` | anonymous:no-strings | pure-helper |  |
| 005f8880 | `sub_5F8880` | anonymous:other-strings | pure-helper | ->5f9dd0,449310 |
| 005f8930 | `sub_5F8930` | anonymous:no-strings | pure-helper | ->5f9760 |
| 005f8960 | `sub_5F8960` | anonymous:other-strings | pure-helper | ->5f89c0,5f89c0 |
| 005f9dd0 | `sub_5F9DD0` | anonymous:no-strings | pure-helper | ->5f9f60 |
| 005f9ee0 | `sub_5F9EE0` | anonymous:no-strings | pure-helper | ->4e9a10,430310 |
| 005f9f60 | `sub_5F9F60` | anonymous:no-strings | pure-helper | ->5f9f60,5f71d0 |
| 005fa410 | `sub_5FA410` | anonymous:no-strings | pure-helper | ->5f71d0 |
| 005fa430 | `sub_5FA430` | library:stl | library | ->5fa486,5fa486 |
| 005faaf0 | `sub_5FAAF0` | anonymous:no-strings | pure-helper | ->487270,5fa810 |
| 005fb090 | `sub_5FB090` | anonymous:no-strings | pure-helper | ->5ff3c0 |
| 005fb310 | `sub_5FB310` | anonymous:other-strings | pure-helper | ->4b50d0,5ff3c0 |
| 005fb6a0 | `sub_5FB6A0` | anonymous:no-strings | pure-helper | ->413550,4e9a10 |
| 005fb8f0 | `sub_5FB8F0` | anonymous:no-strings | pure-helper | ->5f6bb0 |
| 005fb920 | `sub_5FB920` | anonymous:no-strings | pure-helper |  |
| 005fb940 | `sub_5FB940` | anonymous:no-strings | pure-helper | ->5faaf0 |
| 005fb960 | `sub_5FB960` | anonymous:no-strings | pure-helper |  |
| 005fb9b0 | `sub_5FB9B0` | anonymous:no-strings | pure-helper |  |
| 005fba00 | `sub_5FBA00` | anonymous:no-strings | pure-helper | ->5fabc0 |
| 005fba30 | `sub_5FBA30` | anonymous:no-strings | pure-helper |  |
| 005fba40 | `sub_5FBA40` | anonymous:no-strings | pure-helper | ->5fac80 |
| 005fba60 | `sub_5FBA60` | anonymous:no-strings | pure-helper | ->5fac20 |
| 005fba80 | `sub_5FBA80` | anonymous:no-strings | pure-helper |  |
| 005fba90 | `sub_5FBA90` | anonymous:no-strings | pure-helper |  |
| 005fbb10 | `sub_5FBB10` | anonymous:no-strings | pure-helper | ->5fb310 |
| 005fe0f0 | `sub_5FE0F0` | anonymous:no-strings | pure-helper |  |
| 005ff3c0 | `sub_5FF3C0` | anonymous:no-strings | pure-helper | ->5f7180,411b10 |
| 005ff5a0 | `sub_5FF5A0` | anonymous:no-strings | pure-helper | ->5ff5a0,5ff5a0 |
