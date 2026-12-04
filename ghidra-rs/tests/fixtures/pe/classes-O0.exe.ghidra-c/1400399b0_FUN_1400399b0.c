
undefined8 FUN_1400399b0(uint *param_1,longlong param_2,undefined8 *param_3,undefined1 **param_4)

{
  undefined8 *puVar1;
  longlong *plVar2;
  char *pcVar3;
  code *pcVar4;
  longlong lVar5;
  bool bVar6;
  undefined8 *_Memory;
  undefined1 *puVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined1 **ppuVar10;
  longlong *plVar11;
  longlong lVar12;
  void *pvVar13;
  undefined4 uVar14;
  undefined8 uVar15;
  longlong lVar16;
  uint uVar17;
  undefined1 *puVar18;
  undefined1 *puVar19;
  ushort uVar20;
  undefined8 *puVar21;
  char *pcVar22;
  char *pcVar23;
  char *pcVar24;
  undefined1 **ppuVar25;
  undefined8 auStackX_8 [4];
  undefined1 uStack00000000000000b0;
  undefined1 uStack00000000000000b8;
  undefined1 uStack00000000000000c0;
  undefined1 uStack00000000000000c8;
  undefined1 uStack00000000000000d0;
  undefined1 uStack00000000000000d8;
  undefined1 uStack00000000000000e0;
  undefined1 uStack00000000000000e8;
  undefined1 uStack00000000000000f0;
  undefined1 uStack00000000000000f8;
  undefined1 uStack0000000000000100;
  undefined1 uStack0000000000000108;
  undefined1 uStack0000000000000110;
  undefined1 uStack0000000000000118;
  undefined1 uStack0000000000000120;
  undefined1 uStack0000000000000128;
  undefined1 uStack0000000000000130;
  undefined1 uStack0000000000000138;
  undefined1 uStack0000000000000140;
  undefined1 uStack0000000000000148;
  undefined1 uStack0000000000000150;
  undefined1 uStack0000000000000158;
  undefined1 uStack0000000000000160;
  undefined1 uStack0000000000000168;
  undefined1 uStack0000000000000170;
  undefined1 uStack0000000000000178;
  undefined1 uStack0000000000000180;
  undefined1 uStack0000000000000188;
  undefined1 uStack0000000000000190;
  undefined1 uStack0000000000000198;
  undefined1 uStack00000000000001a0;
  undefined1 uStack00000000000001a8;
  undefined1 uStack00000000000001b0;
  undefined1 uStack00000000000001b8;
  undefined1 uStack00000000000001c0;
  undefined1 uStack00000000000001c8;
  undefined1 uStack00000000000001d0;
  undefined1 uStack00000000000001d8;
  undefined1 uStack00000000000001e0;
  undefined1 uStack00000000000001e8;
  undefined1 uStack00000000000001f0;
  undefined1 uStack00000000000001f8;
  undefined1 uStack0000000000000200;
  undefined1 uStack0000000000000208;
  undefined1 uStack0000000000000210;
  undefined1 uStack0000000000000218;
  undefined8 uStack_48;
  
  uStack_48 = 0x1400399c6;
  uVar8 = FUN_140012df0();
  lVar5 = -uVar8;
  if ((param_1 == (uint *)0x0) || (param_3 == (undefined8 *)0x0 && param_2 != 0)) {
    if (param_4 != (undefined1 **)0x0) {
      *(undefined4 *)param_4 = 0xfffffffd;
    }
    return 0;
  }
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x50) = 0x140039a09;
  puVar21 = param_3;
  ppuVar25 = param_4;
  uVar9 = FUN_140011c10((longlong)param_1);
  *(uint **)((longlong)auStackX_8 + lVar5 + -0x28) = param_1;
  *(ulonglong *)((longlong)auStackX_8 + lVar5 + -0x20) = (longlong)param_1 + uVar9;
  *(longlong *)((longlong)auStackX_8 + lVar5 + -0x18) = (longlong)auStackX_8 + lVar5;
  *(longlong *)((longlong)auStackX_8 + lVar5 + -0x10) = (longlong)auStackX_8 + lVar5;
  *(undefined1 **)((longlong)auStackX_8 + lVar5 + -8) = &uStack0000000000000108 + lVar5;
  *(undefined8 *)((longlong)auStackX_8 + lVar5) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 8) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x10) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x18) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x20) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x28) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x30) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x38) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x40) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x48) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x50) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x58) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x60) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x68) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x70) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x78) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x80) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x88) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x90) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0x98) = 0;
  *(undefined8 *)((longlong)auStackX_8 + lVar5 + 0xa0) = 0;
  *(undefined8 *)(&uStack00000000000000b0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000b8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000c0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000c8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000d0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000d8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000e0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000e8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000f0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000000f8 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000100 + lVar5) = 0;
  *(undefined1 **)(&uStack0000000000000108 + lVar5) = &uStack0000000000000120 + lVar5;
  *(undefined1 **)(&uStack0000000000000110 + lVar5) = &uStack0000000000000120 + lVar5;
  *(longlong *)(&uStack0000000000000118 + lVar5) = (longlong)register0x00000020 + lVar5 + 0x220;
  *(undefined8 *)(&uStack0000000000000120 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000128 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000130 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000138 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000140 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000148 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000150 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000158 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000160 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000168 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000170 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000178 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000180 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000188 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000190 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000198 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001a0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001a8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001b0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001b8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001c0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001c8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001d0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001d8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001e0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001e8 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001f0 + lVar5) = 0;
  *(undefined8 *)(&uStack00000000000001f8 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000200 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000208 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000210 + lVar5) = 0;
  *(undefined8 *)(&uStack0000000000000218 + lVar5) = 0;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x220) =
       (longlong)register0x00000020 + lVar5 + 0x238;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x228) =
       (longlong)register0x00000020 + lVar5 + 0x238;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x230) =
       (longlong)register0x00000020 + lVar5 + 0x278;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x238) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x240) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x248) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x250) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 600) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x260) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x268) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x270) = 0;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x278) =
       (longlong)register0x00000020 + lVar5 + 0x290;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x280) =
       (longlong)register0x00000020 + lVar5 + 0x290;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x288) =
       (longlong)register0x00000020 + lVar5 + 0x2b0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x290) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x298) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2a0) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2a8) = 0;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x2b0) =
       (longlong)register0x00000020 + lVar5 + 0x2c8;
  *(longlong *)((longlong)register0x00000020 + lVar5 + 0x2b8) =
       (longlong)register0x00000020 + lVar5 + 0x2c8;
  uVar8 = (longlong)register0x00000020 + lVar5 + 0x2e8;
  *(ulonglong *)((longlong)register0x00000020 + lVar5 + 0x2c0) = uVar8;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2d8) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2e0) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2c8) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2d0) = 0;
  *(undefined2 *)((longlong)register0x00000020 + lVar5 + 0x2e8) = 1;
  *(undefined1 *)((longlong)register0x00000020 + lVar5 + 0x2ea) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2f0) = 0xffffffffffffffff;
  *(undefined4 *)((longlong)register0x00000020 + lVar5 + 0x300) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x2f8) = 0;
  puVar1 = (undefined8 *)((longlong)register0x00000020 + lVar5 + 0x310);
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x310) = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x318) = 0;
  *(undefined8 **)((longlong)register0x00000020 + lVar5 + 0x1310) = puVar1;
  if (uVar9 < 2) {
LAB_140039c50:
    *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x50) = 0x140039c59;
    ppuVar10 = FUN_14003ae30((longlong *)((longlong)auStackX_8 + lVar5 + -0x28),uVar8,puVar21,
                             ppuVar25);
    puVar18 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
    puVar19 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
    puVar7 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
    if (*(longlong *)((longlong)auStackX_8 + lVar5 + -0x20) ==
        *(longlong *)((longlong)auStackX_8 + lVar5 + -0x28)) {
joined_r0x00014003a06e:
      puVar18 = puVar7;
      if (ppuVar10 != (undefined1 **)0x0) goto LAB_140039df3;
    }
    uVar14 = 0xfffffffe;
    uVar15 = 0;
  }
  else {
    if ((ushort)*param_1 != 0x5a5f) {
      if (uVar9 == 2) goto LAB_140039c50;
      uVar17 = (ushort)*param_1 ^ 0x5f5f;
      uVar8 = (ulonglong)uVar17;
      uVar20 = *(byte *)((longlong)param_1 + 2) ^ 0x5a | (ushort)uVar17;
      puVar21 = (undefined8 *)(ulonglong)uVar20;
      if (uVar20 == 0) {
        lVar12 = 3;
        puVar21 = (undefined8 *)0x0;
        goto LAB_140039c7f;
      }
      if (uVar9 < 4) goto LAB_140039c50;
      if (*param_1 == 0x5a5f5f5f) {
        lVar12 = 4;
      }
      else {
        if ((uVar9 == 4) ||
           (uVar17 = (byte)param_1[1] ^ 0x5a | *param_1 ^ 0x5f5f5f5f, uVar8 = (ulonglong)uVar17,
           uVar17 != 0)) goto LAB_140039c50;
        lVar12 = 5;
        uVar8 = 0;
      }
      *(longlong *)((longlong)auStackX_8 + lVar5 + -0x28) = (longlong)param_1 + lVar12;
      *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x50) = 0x140039da4;
      lVar12 = FUN_14003a260((longlong *)((longlong)auStackX_8 + lVar5 + -0x28),uVar8,puVar21,
                             (ulonglong)ppuVar25);
      puVar19 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
      *(longlong *)((longlong)register0x00000020 + lVar5 + 0x1328) = lVar12;
      if (lVar12 != 0) {
        plVar2 = *(longlong **)((longlong)auStackX_8 + lVar5 + -0x28);
        pcVar3 = *(char **)((longlong)auStackX_8 + lVar5 + -0x20);
        if ((0xc < (ulonglong)((longlong)pcVar3 - (longlong)plVar2)) &&
           (*(longlong *)((longlong)plVar2 + 5) == 0x656b6f766e695f6b &&
            *plVar2 == 0x695f6b636f6c625f)) {
          pcVar22 = (char *)((longlong)plVar2 + 0xd);
          *(char **)((longlong)auStackX_8 + lVar5 + -0x28) = pcVar22;
          if ((pcVar22 == pcVar3) || (*pcVar22 != '_')) {
            bVar6 = false;
          }
          else {
            pcVar22 = (char *)((longlong)plVar2 + 0xe);
            *(char **)((longlong)auStackX_8 + lVar5 + -0x28) = pcVar22;
            bVar6 = true;
          }
          if ((pcVar3 != pcVar22) && ((int)*pcVar22 - 0x30U < 10)) {
            pcVar23 = pcVar22;
            do {
              if (9 < (int)*pcVar23 - 0x30U) {
                pcVar24 = pcVar23;
                goto LAB_14003a02f;
              }
              pcVar23 = pcVar23 + 1;
              *(char **)((longlong)auStackX_8 + lVar5 + -0x28) = pcVar23;
            } while (pcVar23 != pcVar3);
            pcVar24 = pcVar3;
LAB_14003a02f:
            ppuVar25 = (undefined1 **)CONCAT71((int7)((ulonglong)pcVar24 >> 8),pcVar24 == pcVar22);
            bVar6 = (bool)(bVar6 & pcVar24 == pcVar22);
            pcVar22 = pcVar23;
          }
          if (!bVar6) {
            if (pcVar3 != pcVar22) {
              if (*pcVar22 != '.') goto LAB_140039de8;
              *(char **)((longlong)auStackX_8 + lVar5 + -0x28) = pcVar3;
            }
            *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x50) = 0x14003a06b;
            ppuVar10 = (undefined1 **)
                       FUN_14003ad70((longlong)auStackX_8 + lVar5 + -0x28,0x140063b01,
                                     (undefined8 *)((longlong)register0x00000020 + lVar5 + 0x1328),
                                     ppuVar25);
            puVar19 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
            puVar7 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
            goto joined_r0x00014003a06e;
          }
        }
      }
LAB_140039de8:
      ppuVar10 = (undefined1 **)0x0;
      puVar7 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
      goto joined_r0x00014003a06e;
    }
    lVar12 = 2;
LAB_140039c7f:
    *(longlong *)((longlong)auStackX_8 + lVar5 + -0x28) = (longlong)param_1 + lVar12;
    *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x50) = 0x140039c8f;
    ppuVar10 = (undefined1 **)
               FUN_14003a260((longlong *)((longlong)auStackX_8 + lVar5 + -0x28),uVar8,puVar21,
                             (ulonglong)ppuVar25);
    puVar19 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
    puVar18 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
    uVar14 = 0xfffffffe;
    if (ppuVar10 == (undefined1 **)0x0) {
      uVar15 = 0;
      goto LAB_140039ef6;
    }
    pcVar3 = *(char **)((longlong)auStackX_8 + lVar5 + -0x28);
    lVar12 = *(longlong *)((longlong)auStackX_8 + lVar5 + -0x20) - (longlong)pcVar3;
    if (lVar12 != 0) {
      if (*pcVar3 != '.') {
        uVar15 = 0;
        puVar18 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
        goto LAB_140039ef6;
      }
      plVar2 = *(longlong **)((longlong)register0x00000020 + lVar5 + 0x1310);
      lVar16 = plVar2[1];
      uVar8 = lVar16 - 0xfc0;
      puVar19 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
      plVar11 = plVar2;
      if (uVar8 < 0xfffffffffffff010) {
        *(undefined1 ***)((longlong)register0x00000020 + lVar5 + 0x1320) = ppuVar10;
        uVar15 = 0x1000;
        *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x50) = 0x140039ce5;
        plVar11 = malloc(0x1000);
        puVar19 = (undefined1 *)((longlong)auStackX_8 + lVar5 + -0x48);
        if (plVar11 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          *(undefined **)((longlong)auStackX_8 + lVar5 + -0x50) = &UNK_14003a083;
          FUN_140005b00(uVar15,uVar8,puVar21,ppuVar25);
        }
        *plVar11 = (longlong)plVar2;
        plVar11[1] = 0;
        *(longlong **)((longlong)register0x00000020 + lVar5 + 0x1310) = plVar11;
        lVar16 = 0;
        ppuVar10 = *(undefined1 ***)((longlong)register0x00000020 + lVar5 + 0x1320);
      }
      plVar11[1] = lVar16 + 0x30;
      *(undefined2 *)((longlong)plVar11 + lVar16 + 0x18) = 0x4001;
      *(byte *)((longlong)plVar11 + lVar16 + 0x1a) =
           *(byte *)((longlong)plVar11 + lVar16 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar11 + lVar16 + 0x10) = &PTR_FUN_140067608;
      *(undefined1 ***)((longlong)plVar11 + lVar16 + 0x20) = ppuVar10;
      ppuVar10 = (undefined1 **)((longlong)plVar11 + lVar16 + 0x10);
      *(char **)((longlong)plVar11 + lVar16 + 0x28) = pcVar3;
      *(longlong *)((longlong)plVar11 + lVar16 + 0x30) = lVar12;
      *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x28) =
           *(undefined8 *)((longlong)auStackX_8 + lVar5 + -0x20);
    }
LAB_140039df3:
    if (param_2 == 0) {
      uVar15 = 0;
    }
    else {
      uVar15 = *param_3;
    }
    *(undefined ***)((longlong)register0x00000020 + lVar5 + 0x1328) = &PTR_FUN_140063a70;
    *(longlong *)((longlong)register0x00000020 + lVar5 + 0x1330) = param_2;
    *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x1338) = 0;
    *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x1340) = uVar15;
    *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x1348) = 0xffffffffffffffff;
    *(undefined4 *)((longlong)register0x00000020 + lVar5 + 0x1350) = 0;
    *(undefined1 *)((longlong)register0x00000020 + lVar5 + 0x1354) = 0;
    pcVar4 = *(code **)(*ppuVar10 + 0x40);
    *(undefined8 *)(puVar19 + -8) = 0x140039e56;
    (*pcVar4)(ppuVar10,(longlong)register0x00000020 + lVar5 + 0x1328);
    if ((*(byte *)((longlong)ppuVar10 + 9) & 0xc0) != 0x40) {
      pcVar4 = *(code **)(*(longlong *)((longlong)register0x00000020 + lVar5 + 0x1328) + 0x18);
      *(undefined8 *)(puVar19 + -8) = 0x140039e74;
      (*pcVar4)((longlong)register0x00000020 + lVar5 + 0x1328);
    }
    lVar12 = *(longlong *)((longlong)register0x00000020 + lVar5 + 0x1338);
    uVar8 = lVar12 + 1;
    if (*(ulonglong *)((longlong)register0x00000020 + lVar5 + 0x1340) < uVar8) {
      uVar8 = *(ulonglong *)((longlong)register0x00000020 + lVar5 + 0x1340) * 2;
      if (uVar8 <= lVar12 + 0x3e1U) {
        uVar8 = lVar12 + 0x3e1U;
      }
      *(ulonglong *)((longlong)register0x00000020 + lVar5 + 0x1340) = uVar8;
      pvVar13 = *(void **)((longlong)register0x00000020 + lVar5 + 0x1330);
      *(undefined8 *)(puVar19 + -8) = 0x140039eaf;
      pvVar13 = realloc(pvVar13,uVar8);
      *(void **)((longlong)register0x00000020 + lVar5 + 0x1330) = pvVar13;
      if (pvVar13 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
        *(undefined8 *)(puVar19 + -8) = 0x14003a07e;
        abort();
      }
      lVar12 = *(longlong *)((longlong)register0x00000020 + lVar5 + 0x1338);
      uVar8 = lVar12 + 1;
    }
    else {
      pvVar13 = *(void **)((longlong)register0x00000020 + lVar5 + 0x1330);
    }
    *(ulonglong *)((longlong)register0x00000020 + lVar5 + 0x1338) = uVar8;
    *(undefined1 *)((longlong)pvVar13 + lVar12) = 0;
    if (param_3 != (undefined8 *)0x0) {
      *param_3 = *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x1338);
    }
    uVar15 = *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x1330);
    uVar14 = 0;
    puVar18 = puVar19;
  }
LAB_140039ef6:
  if (param_4 != (undefined1 **)0x0) {
    *(undefined4 *)param_4 = uVar14;
  }
  puVar21 = *(undefined8 **)((longlong)register0x00000020 + lVar5 + 0x1310);
  while (_Memory = puVar21, _Memory != (undefined8 *)0x0) {
    puVar21 = (undefined8 *)*_Memory;
    *(undefined8 **)((longlong)register0x00000020 + lVar5 + 0x1310) = puVar21;
    if (_Memory != puVar1) {
      *(undefined8 *)(puVar18 + -8) = 0x140039fc0;
      free(_Memory);
      puVar21 = *(undefined8 **)((longlong)register0x00000020 + lVar5 + 0x1310);
    }
  }
  *puVar1 = 0;
  *(undefined8 *)((longlong)register0x00000020 + lVar5 + 0x318) = 0;
  *(undefined8 **)((longlong)register0x00000020 + lVar5 + 0x1310) = puVar1;
  pvVar13 = *(void **)((longlong)register0x00000020 + lVar5 + 0x2b0);
  if (pvVar13 != (void *)((longlong)register0x00000020 + lVar5 + 0x2c8)) {
    *(undefined8 *)(puVar18 + -8) = 0x140039f33;
    free(pvVar13);
  }
  pvVar13 = *(void **)((longlong)register0x00000020 + lVar5 + 0x278);
  if (pvVar13 != (void *)((longlong)register0x00000020 + lVar5 + 0x290)) {
    *(undefined8 *)(puVar18 + -8) = 0x140039f4b;
    free(pvVar13);
  }
  pvVar13 = *(void **)((longlong)register0x00000020 + lVar5 + 0x220);
  if (pvVar13 != (void *)((longlong)register0x00000020 + lVar5 + 0x238)) {
    *(undefined8 *)(puVar18 + -8) = 0x140039f5c;
    free(pvVar13);
  }
  puVar19 = *(undefined1 **)(&uStack0000000000000108 + lVar5);
  if (puVar19 != &uStack0000000000000120 + lVar5) {
    *(undefined8 *)(puVar18 + -8) = 0x140039f6d;
    free(puVar19);
  }
  pvVar13 = *(void **)((longlong)auStackX_8 + lVar5 + -0x18);
  if (pvVar13 != (void *)((longlong)auStackX_8 + lVar5)) {
    *(undefined8 *)(puVar18 + -8) = 0x140039f7b;
    free(pvVar13);
  }
  return uVar15;
}

