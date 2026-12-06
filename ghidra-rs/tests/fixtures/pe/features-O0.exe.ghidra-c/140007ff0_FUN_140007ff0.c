
void FUN_140007ff0(undefined8 *param_1,int *param_2,int *param_3,int *param_4)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  longlong lVar4;
  short sVar5;
  longlong lVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  char cVar11;
  byte bVar12;
  byte bVar13;
  ushort uVar14;
  undefined8 *puVar15;
  ulonglong uVar16;
  longlong lVar17;
  int *piVar18;
  uint uVar19;
  uint uVar20;
  longlong lVar21;
  uint uVar22;
  ulonglong uVar23;
  longlong lVar24;
  ulonglong uVar25;
  uint uVar26;
  ulonglong uVar27;
  bool bVar28;
  uint auStack_240 [128];
  
  uVar8 = FUN_140004ec0();
  lVar6 = -uVar8;
  uVar8 = *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x42a8);
  if (uVar8 == 0) {
    uVar20 = 1;
  }
  else {
    uVar14 = (short)(((int)uVar8 + 7U & 0x1fff8) >> 3) - 1;
    sVar5 = 0xf;
    if (uVar14 != 0) {
      for (; uVar14 >> sVar5 == 0; sVar5 = sVar5 + -1) {
      }
    }
    uVar22 = 1 << (0x10 - ((byte)sVar5 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar20 = 0x10;
    if (uVar22 < 0x10) {
      uVar20 = uVar22;
    }
  }
  uVar20 = -uVar20 & ((ushort)(((short)((uVar8 & 0xffff) >> 3) + 1) - (ushort)((uVar8 & 7) == 0)) +
                     uVar20) - 1;
  uVar10 = (ulonglong)uVar20 & 0xffff;
  uVar8 = uVar10 >> 2;
  iVar1 = param_2[uVar8 - 1];
  iVar2 = param_3[uVar8 - 1];
  uVar22 = (uint)uVar8;
  if ((iVar1 < 0) && ((short)uVar20 != 0)) {
    if ((int)uVar10 == 4) {
      bVar28 = true;
      uVar23 = 0;
    }
    else {
      bVar28 = true;
      uVar23 = 0;
      do {
        uVar26 = param_2[uVar23];
        param_4[uVar23] = (uint)bVar28 + ~uVar26;
        uVar26 = (uint)CARRY4((uint)bVar28,~uVar26);
        bVar28 = CARRY4(~param_2[uVar23 + 1],uVar26);
        param_4[uVar23 + 1] = ~param_2[uVar23 + 1] + uVar26;
        uVar23 = uVar23 + 2;
      } while ((uVar22 & 0x1ffe) != uVar23);
      if ((uVar8 & 1) == 0) goto LAB_140008118;
    }
    param_4[uVar23] = (uint)bVar28 + ~param_2[uVar23];
  }
LAB_140008118:
  if (iVar2 < 0) {
    piVar18 = (int *)((longlong)param_4 + uVar10);
    if ((uVar20 & 0xffff) == 0) {
      if (iVar1 < 0) {
        param_2 = param_4;
      }
      param_3 = piVar18;
      goto LAB_140008220;
    }
    if ((int)uVar10 == 4) {
      bVar28 = true;
      uVar23 = 0;
LAB_1400081aa:
      piVar18[uVar23] = (uint)bVar28 + ~param_3[uVar23];
    }
    else {
      bVar28 = true;
      uVar23 = 0;
      do {
        uVar26 = param_3[uVar23];
        *(uint *)((longlong)param_4 + uVar23 * 4 + uVar10) = (uint)bVar28 + ~uVar26;
        uVar26 = (uint)CARRY4((uint)bVar28,~uVar26);
        bVar28 = CARRY4(~param_3[uVar23 + 1],uVar26);
        *(uint *)((longlong)param_4 + uVar23 * 4 + uVar10 + 4) = ~param_3[uVar23 + 1] + uVar26;
        uVar23 = uVar23 + 2;
      } while ((uVar22 & 0x1ffe) != uVar23);
      if ((uVar8 & 1) != 0) goto LAB_1400081aa;
    }
    if (iVar1 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if (iVar1 < 0) {
      param_2 = param_4;
    }
    piVar18 = param_3;
    if ((uVar20 & 0xffff) == 0) goto LAB_140008220;
  }
  uVar26 = (uint)(uVar10 - 4);
  puVar15 = param_1;
  if ((~uVar26 & 0x1c) != 0) {
    uVar23 = (ulonglong)(((uint)(uVar10 - 4 >> 2) & 0x3fffffff) + 1 & 7);
    do {
      *(undefined4 *)puVar15 = 0;
      puVar15 = (undefined8 *)((longlong)puVar15 + 4);
      uVar23 = uVar23 - 1;
    } while (uVar23 != 0);
  }
  param_3 = piVar18;
  if (0x1b < uVar26) {
    do {
      *puVar15 = 0;
      puVar15[1] = 0;
      puVar15[2] = 0;
      puVar15[3] = 0;
      puVar15 = puVar15 + 4;
    } while (puVar15 != (undefined8 *)((longlong)param_1 + uVar10));
  }
LAB_140008220:
  uVar16 = uVar8 - 1;
  lVar17 = -(ulonglong)(uVar22 * 4);
  uVar23 = uVar8 - 2;
  while (uVar22 = param_2[uVar23 + 1], uVar22 == 0) {
    lVar17 = lVar17 + 4;
    uVar23 = uVar23 - 1;
    if (uVar23 == 0xfffffffffffffffe) goto joined_r0x0001400082c5;
  }
  *(int *)((longlong)auStack_240 + lVar6 + 0x4230) = iVar1;
  *(undefined8 **)((longlong)auStack_240 + lVar6 + 0x4228) = param_1;
  uVar26 = param_3[uVar8 - 1];
  uVar25 = uVar23 + 1;
  *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4220) = uVar8;
  *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4218) = uVar16;
  if (uVar26 == 0) {
    uVar8 = *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4220);
    do {
      uVar16 = uVar8;
      uVar26 = param_3[uVar16 - 2];
      uVar8 = uVar16 - 1;
    } while (uVar26 == 0);
    uVar16 = uVar16 - 2;
  }
  if (uVar25 < uVar16) {
    param_1 = *(undefined8 **)((longlong)auStack_240 + lVar6 + 0x4228);
    uVar8 = *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4220);
    iVar1 = *(int *)((longlong)auStack_240 + lVar6 + 0x4230);
    uVar16 = *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4218);
    if ((uVar20 & 0xffff) != 0) {
      uVar23 = 0;
      do {
        *(undefined1 *)((longlong)param_1 + uVar23) = *(undefined1 *)((longlong)param_2 + uVar23);
        uVar23 = uVar23 + 1;
      } while (uVar23 < uVar10);
    }
    goto joined_r0x0001400082c5;
  }
  uVar20 = 0x1f;
  if (uVar26 != 0) {
    for (; uVar26 >> uVar20 == 0; uVar20 = uVar20 - 1) {
    }
  }
  *(uint *)((longlong)auStack_240 + lVar6 + 0x4238) = uVar20 ^ 0x1f;
  cVar11 = (char)((' ' - (char)(uVar20 ^ 0x1f)) * '\x04') >> 2;
  *(char *)((longlong)auStack_240 + lVar6 + 0x423f) = cVar11;
  *(int *)((longlong)auStack_240 + lVar6 + 0x4234) = (int)cVar11;
  if (uVar16 != 0) {
    uVar20 = param_3[uVar16];
    uVar10 = uVar16;
    if ((uVar16 & 1) != 0) {
      uVar19 = uVar20 << ((byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238) & 0x1f);
      uVar20 = param_3[uVar16 - 1];
      bVar13 = *(byte *)((longlong)auStack_240 + lVar6 + 0x423f);
      uVar26 = 0;
      if (-1 < (char)bVar13) {
        uVar26 = uVar20 >> (bVar13 & 0x1f);
      }
      *(uint *)((longlong)auStack_240 + uVar16 * 4 + lVar6 + 0x204) = uVar26 | uVar19;
      uVar10 = uVar16 - 1;
    }
    if (uVar16 != 1) {
      *(int **)((longlong)auStack_240 + lVar6 + 0x4208) = param_2;
      bVar13 = *(byte *)((longlong)auStack_240 + lVar6 + 0x423f);
      *(int **)((longlong)auStack_240 + lVar6 + 0x4210) = param_3;
      uVar3 = *(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238);
      lVar4 = *(longlong *)((longlong)auStack_240 + lVar6 + 0x4210);
      do {
        bVar12 = (byte)uVar3;
        uVar26 = *(uint *)(lVar4 + -4 + uVar10 * 4);
        uVar19 = uVar26 >> (bVar13 & 0x1f);
        if ((char)bVar13 < '\0') {
          uVar19 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar10 * 4 + lVar6 + 0x204) =
             uVar19 | uVar20 << (bVar12 & 0x1f);
        uVar20 = *(uint *)(lVar4 + -8 + uVar10 * 4);
        uVar19 = uVar20 >> (bVar13 & 0x1f);
        if ((char)bVar13 < '\0') {
          uVar19 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar10 * 4 + lVar6 + 0x200) =
             uVar26 << (bVar12 & 0x1f) | uVar19;
        uVar10 = uVar10 - 2;
      } while (uVar10 != 0);
      param_3 = *(int **)((longlong)auStack_240 + lVar6 + 0x4210);
      param_2 = *(int **)((longlong)auStack_240 + lVar6 + 0x4208);
    }
  }
  bVar13 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238);
  *(int *)((longlong)auStack_240 + lVar6 + 0x204) = *param_3 << (bVar13 & 0x1f);
  uVar20 = 0;
  if (-1 < *(char *)((longlong)auStack_240 + lVar6 + 0x423f)) {
    uVar20 = uVar22 >> ((byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4234) & 0x1f);
  }
  *(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar6 + 0x220c) = uVar20;
  if (uVar23 != 0xffffffffffffffff) {
    if ((uVar25 & 1) != 0) {
      uVar26 = uVar22 << ((byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238) & 0x1f);
      uVar22 = param_2[uVar23];
      uVar20 = 0;
      if (-1 < *(char *)((longlong)auStack_240 + lVar6 + 0x423f)) {
        uVar20 = uVar22 >> ((byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4234) & 0x1f);
      }
      *(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar6 + 0x2208) = uVar20 | uVar26;
      uVar25 = uVar23;
    }
    bVar13 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238);
    cVar11 = *(char *)((longlong)auStack_240 + lVar6 + 0x423f);
    uVar3 = *(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4234);
    if (uVar23 != 0) {
      do {
        uVar20 = param_2[uVar25 - 1];
        bVar12 = (byte)uVar3;
        uVar26 = uVar20 >> (bVar12 & 0x1f);
        if (cVar11 < '\0') {
          uVar26 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar25 * 4 + lVar6 + 0x2204) =
             uVar26 | uVar22 << (bVar13 & 0x1f);
        uVar22 = param_2[uVar25 - 2];
        uVar26 = uVar22 >> (bVar12 & 0x1f);
        if (cVar11 < '\0') {
          uVar26 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar25 * 4 + lVar6 + 0x2200) =
             uVar20 << (bVar13 & 0x1f) | uVar26;
        uVar25 = uVar25 - 2;
      } while (uVar25 != 0);
    }
  }
  *(int *)((longlong)auStack_240 + lVar6 + 0x2204) = *param_2 << (bVar13 & 0x1f);
  lVar24 = (uVar23 - uVar8) + 2;
  lVar4 = uVar16 * 4 + lVar6;
  uVar23 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar16 * 4 + lVar6 + 0x204);
  uVar10 = uVar16 + 1 & 0xfffffffffffffffe;
  lVar17 = (longlong)auStack_240 + ((uVar8 * -4 + lVar6) - lVar17) + 0x2204;
  do {
    uVar8 = *(ulonglong *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2204);
    if (uVar8 >> 0x20 == 0) {
      uVar25 = (uVar8 & 0xffffffff) / uVar23;
      uVar8 = (uVar8 & 0xffffffff) % uVar23;
      if (uVar16 == 0) goto LAB_1400085b0;
LAB_1400085e0:
      do {
        if ((uVar25 >> 0x20 == 0) &&
           (*(uint *)((longlong)auStack_240 + uVar16 * 4 + lVar6 + 0x200) * uVar25 <=
            ((ulonglong)*(uint *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2200) |
            uVar8 << 0x20))) break;
        uVar25 = uVar25 - 1;
        uVar8 = uVar8 + uVar23;
      } while (uVar8 >> 0x20 == 0);
    }
    else {
      uVar25 = uVar8 / uVar23;
      uVar8 = uVar8 % uVar23;
      if (uVar16 != 0) goto LAB_1400085e0;
LAB_1400085b0:
      do {
        if (uVar25 >> 0x20 == 0) break;
        uVar25 = uVar25 - 1;
        uVar8 = uVar8 + uVar23;
      } while (uVar8 >> 0x20 == 0);
    }
    lVar7 = lVar24 * 4 + lVar6 + 0x1fc4;
    lVar21 = 0;
    uVar8 = 0;
    if (uVar16 == 0) {
LAB_1400086a0:
      uVar25 = uVar25 * *(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x204);
      lVar21 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar7 + 0x240) -
               ((uVar25 & 0xffffffff) + lVar21);
      *(int *)((longlong)auStack_240 + uVar8 * 4 + lVar7 + 0x240) = (int)lVar21;
      lVar21 = (ulonglong)*(uint *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2208) -
               ((uVar25 >> 0x20) - (lVar21 >> 0x20));
      *(int *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2208) = (int)lVar21;
    }
    else {
      do {
        uVar27 = *(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x204) * uVar25;
        lVar21 = (ulonglong)*(uint *)(lVar17 + uVar8 * 4) - ((uVar27 & 0xffffffff) + lVar21);
        *(int *)(lVar17 + uVar8 * 4) = (int)lVar21;
        uVar9 = *(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x208) * uVar25;
        lVar21 = (ulonglong)*(uint *)(lVar17 + 4 + uVar8 * 4) -
                 ((uVar9 & 0xffffffff) + ((uVar27 >> 0x20) - (lVar21 >> 0x20)));
        *(int *)(lVar17 + 4 + uVar8 * 4) = (int)lVar21;
        lVar21 = (uVar9 >> 0x20) - (lVar21 >> 0x20);
        uVar8 = uVar8 + 2;
      } while (uVar10 != uVar8);
      if ((uVar16 + 1 & 1) != 0) goto LAB_1400086a0;
      lVar21 = (ulonglong)*(uint *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2208) - lVar21;
      *(int *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2208) = (int)lVar21;
    }
    if (lVar21 < 0) {
      uVar25 = 0;
      uVar8 = 0;
      if (uVar16 == 0) {
LAB_140008550:
        uVar25 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x204) +
                 (ulonglong)*(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar7 + 0x240) + uVar25;
        *(int *)((longlong)auStack_240 + uVar8 * 4 + lVar7 + 0x240) = (int)uVar25;
        uVar25 = uVar25 >> 0x20;
      }
      else {
        do {
          uVar25 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x204) +
                   *(uint *)(lVar17 + uVar8 * 4) + uVar25;
          *(int *)(lVar17 + uVar8 * 4) = (int)uVar25;
          uVar25 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x208) +
                   (ulonglong)*(uint *)(lVar17 + 4 + uVar8 * 4) + (uVar25 >> 0x20);
          *(int *)(lVar17 + 4 + uVar8 * 4) = (int)uVar25;
          uVar25 = uVar25 >> 0x20;
          uVar8 = uVar8 + 2;
        } while (uVar10 != uVar8);
        if ((uVar16 + 1 & 1) != 0) goto LAB_140008550;
      }
      piVar18 = (int *)((longlong)auStack_240 + lVar24 * 4 + lVar4 + 0x2208);
      *piVar18 = *piVar18 + (int)uVar25;
    }
    lVar17 = lVar17 + -4;
    bVar28 = lVar24 != 0;
    lVar24 = lVar24 + -1;
  } while (bVar28);
  uVar20 = *(uint *)((longlong)auStack_240 + lVar6 + 0x2204);
  uVar8 = 0;
  if (uVar16 == 0) {
    param_1 = *(undefined8 **)((longlong)auStack_240 + lVar6 + 0x4228);
    bVar13 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238);
    cVar11 = *(char *)((longlong)auStack_240 + lVar6 + 0x423f);
    bVar12 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4234);
LAB_1400087e2:
    uVar22 = 0;
    if (-1 < cVar11) {
      uVar22 = *(int *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x2208) << (bVar12 & 0x1f);
    }
    *(uint *)((longlong)param_1 + uVar8 * 4) = uVar22 | uVar20 >> (bVar13 & 0x1f);
  }
  else {
    param_1 = *(undefined8 **)((longlong)auStack_240 + lVar6 + 0x4228);
    bVar13 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4238);
    cVar11 = *(char *)((longlong)auStack_240 + lVar6 + 0x423f);
    bVar12 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar6 + 0x4234);
    do {
      uVar22 = *(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x2208);
      uVar26 = uVar22 << (bVar12 & 0x1f);
      if (cVar11 < '\0') {
        uVar26 = 0;
      }
      *(uint *)((longlong)param_1 + uVar8 * 4) = uVar26 | uVar20 >> (bVar13 & 0x1f);
      uVar20 = *(uint *)((longlong)auStack_240 + uVar8 * 4 + lVar6 + 0x220c);
      uVar26 = uVar20 << (bVar12 & 0x1f);
      if (cVar11 < '\0') {
        uVar26 = 0;
      }
      *(uint *)((longlong)param_1 + uVar8 * 4 + 4) = uVar22 >> (bVar13 & 0x1f) | uVar26;
      uVar8 = uVar8 + 2;
    } while (uVar10 != uVar8);
    if ((uVar16 + 1 & 1) != 0) goto LAB_1400087e2;
  }
  *(uint *)((longlong)param_1 + uVar16 * 4) =
       *(uint *)((longlong)auStack_240 + uVar16 * 4 + lVar6 + 0x2204) >> (bVar13 & 0x1f);
  uVar8 = *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4220);
  iVar1 = *(int *)((longlong)auStack_240 + lVar6 + 0x4230);
  uVar16 = *(ulonglong *)((longlong)auStack_240 + lVar6 + 0x4218);
joined_r0x0001400082c5:
  if (iVar1 < 0) {
    if (uVar16 == 0) {
      bVar28 = true;
      uVar10 = 0;
    }
    else {
      bVar28 = true;
      uVar10 = 0;
      do {
        uVar20 = *(uint *)((longlong)param_1 + uVar10 * 4 + 4);
        uVar22 = ~*(uint *)((longlong)param_1 + uVar10 * 4);
        *(uint *)((longlong)param_1 + uVar10 * 4) = bVar28 + uVar22;
        uVar20 = ~uVar20;
        uVar22 = (uint)CARRY4((uint)bVar28,uVar22);
        bVar28 = CARRY4(uVar20,uVar22);
        *(uint *)((longlong)param_1 + uVar10 * 4 + 4) = uVar20 + uVar22;
        uVar10 = uVar10 + 2;
      } while (((uint)uVar8 & 0x1ffe) != uVar10);
      if ((uVar8 & 1) == 0) {
        return;
      }
    }
    *(uint *)((longlong)param_1 + uVar10 * 4) =
         (uint)bVar28 + ~*(uint *)((longlong)param_1 + uVar10 * 4);
  }
  return;
}

