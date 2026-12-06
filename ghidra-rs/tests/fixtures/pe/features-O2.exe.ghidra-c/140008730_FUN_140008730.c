
void FUN_140008730(undefined8 *param_1,int *param_2,int *param_3,ulonglong param_4)

{
  int *piVar1;
  int iVar2;
  undefined4 uVar3;
  short sVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  ushort uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  char cVar13;
  byte bVar14;
  byte bVar15;
  undefined8 *puVar16;
  ulonglong uVar17;
  longlong lVar18;
  longlong lVar19;
  ulonglong uVar20;
  uint uVar21;
  uint uVar22;
  ulonglong uVar23;
  uint uVar24;
  longlong lVar25;
  int iVar26;
  ulonglong uVar27;
  bool bVar28;
  uint auStack_240 [128];
  
  uVar10 = FUN_140004530();
  lVar5 = -uVar10;
  if (param_4 == 0) {
    uVar21 = 1;
  }
  else {
    uVar8 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar4 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar4 == 0; sVar4 = sVar4 + -1) {
      }
    }
    uVar9 = 1 << (0x10 - ((byte)sVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar21 = 0x10;
    if (uVar9 < 0x10) {
      uVar21 = uVar9;
    }
  }
  uVar21 = -uVar21 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0)
                              ) + uVar21) - 1;
  uVar12 = (ulonglong)uVar21 & 0xffff;
  uVar10 = uVar12 >> 2;
  iVar26 = param_2[uVar10 - 1];
  iVar2 = param_3[uVar10 - 1];
  if ((iVar26 < 0) && ((short)uVar21 != 0)) {
    if ((int)uVar12 == 4) {
      uVar9 = 1;
      uVar23 = 0;
    }
    else {
      uVar9 = 1;
      uVar23 = 0;
      do {
        uVar22 = param_2[uVar23];
        param_2[uVar23] = uVar9 + ~uVar22;
        uVar22 = (uint)CARRY4(uVar9,~uVar22);
        uVar9 = (uint)CARRY4(~param_2[uVar23 + 1],uVar22);
        param_2[uVar23 + 1] = ~param_2[uVar23 + 1] + uVar22;
        uVar23 = uVar23 + 2;
      } while (((uint)uVar10 & 0x1ffe) != uVar23);
      if ((uVar10 & 1) == 0) goto LAB_140008849;
    }
    param_2[uVar23] = uVar9 + ~param_2[uVar23];
  }
LAB_140008849:
  if (iVar2 < 0 && (uVar21 & 0xffff) != 0) {
    if ((int)uVar12 == 4) {
      bVar28 = true;
      uVar23 = 0;
    }
    else {
      bVar28 = true;
      uVar23 = 0;
      do {
        uVar9 = param_3[uVar23];
        param_3[uVar23] = (uint)bVar28 + ~uVar9;
        uVar9 = (uint)CARRY4((uint)bVar28,~uVar9);
        bVar28 = CARRY4(~param_3[uVar23 + 1],uVar9);
        param_3[uVar23 + 1] = ~param_3[uVar23 + 1] + uVar9;
        uVar23 = uVar23 + 2;
      } while (((uint)uVar10 & 0x1ffe) != uVar23);
      if ((uVar10 & 1) == 0) goto LAB_1400088ca;
    }
    param_3[uVar23] = (uint)bVar28 + ~param_3[uVar23];
LAB_1400088ca:
    uVar9 = (uint)(uVar12 - 4);
    puVar16 = param_1;
    if ((~uVar9 & 0x1c) != 0) {
      uVar23 = (ulonglong)(((uint)(uVar12 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)puVar16 = 0;
        puVar16 = (undefined8 *)((longlong)puVar16 + 4);
        uVar23 = uVar23 - 1;
      } while (uVar23 != 0);
    }
    if (0x1b < uVar9) {
      do {
        *puVar16 = 0;
        puVar16[1] = 0;
        puVar16[2] = 0;
        puVar16[3] = 0;
        puVar16 = puVar16 + 4;
      } while (puVar16 != (undefined8 *)((longlong)param_1 + uVar12));
    }
  }
  else if ((uVar21 & 0xffff) != 0) goto LAB_1400088ca;
  uVar23 = uVar10 - 1;
  uVar9 = param_2[uVar10 - 1];
  uVar17 = uVar23;
  if (uVar9 == 0) {
    do {
      if (uVar17 == 0) goto LAB_1400089c2;
      uVar9 = param_2[uVar17 - 1];
      uVar17 = uVar17 - 1;
    } while (uVar9 == 0);
  }
  *(int *)((longlong)auStack_240 + lVar5 + 0x4220) = iVar26;
  *(undefined8 **)((longlong)auStack_240 + lVar5 + 0x4218) = param_1;
  uVar22 = param_3[uVar10 - 1];
  uVar27 = uVar23;
  if (uVar22 == 0) {
    do {
      uVar22 = param_3[uVar27 - 1];
      uVar27 = uVar27 - 1;
    } while (uVar22 == 0);
  }
  *(ulonglong *)((longlong)auStack_240 + lVar5 + 0x4210) = uVar23;
  lVar25 = uVar17 - uVar27;
  if (uVar17 < uVar27) {
    param_1 = *(undefined8 **)((longlong)auStack_240 + lVar5 + 0x4218);
    iVar26 = *(int *)((longlong)auStack_240 + lVar5 + 0x4220);
    if ((uVar21 & 0xffff) != 0) {
      uVar23 = 0;
      do {
        *(undefined1 *)((longlong)param_1 + uVar23) = *(undefined1 *)((longlong)param_2 + uVar23);
        uVar23 = uVar23 + 1;
      } while (uVar23 < uVar12);
    }
LAB_1400089c2:
    lVar25 = uVar10 - 1;
    goto joined_r0x000140008ec8;
  }
  uVar21 = 0x1f;
  if (uVar22 != 0) {
    for (; uVar22 >> uVar21 == 0; uVar21 = uVar21 - 1) {
    }
  }
  *(uint *)((longlong)auStack_240 + lVar5 + 0x4228) = uVar21 ^ 0x1f;
  cVar13 = (char)((' ' - (char)(uVar21 ^ 0x1f)) * '\x04') >> 2;
  *(char *)((longlong)auStack_240 + lVar5 + 0x422f) = cVar13;
  *(int *)((longlong)auStack_240 + lVar5 + 0x4224) = (int)cVar13;
  *(ulonglong *)((longlong)auStack_240 + lVar5 + 0x4208) = uVar10;
  if (uVar27 != 0) {
    uVar21 = param_3[uVar27];
    uVar10 = uVar27;
    if ((uVar27 & 1) != 0) {
      uVar24 = uVar21 << ((byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228) & 0x1f);
      uVar21 = param_3[uVar27 - 1];
      bVar14 = *(byte *)((longlong)auStack_240 + lVar5 + 0x422f);
      uVar22 = 0;
      if (-1 < (char)bVar14) {
        uVar22 = uVar21 >> (bVar14 & 0x1f);
      }
      *(uint *)((longlong)auStack_240 + uVar27 * 4 + lVar5 + 0x204) = uVar22 | uVar24;
      uVar10 = uVar27 - 1;
    }
    if (uVar27 != 1) {
      uVar3 = *(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228);
      bVar14 = *(byte *)((longlong)auStack_240 + lVar5 + 0x422f);
      do {
        bVar15 = (byte)uVar3;
        uVar22 = param_3[uVar10 - 1];
        uVar24 = uVar22 >> (bVar14 & 0x1f);
        if ((char)bVar14 < '\0') {
          uVar24 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar10 * 4 + lVar5 + 0x204) =
             uVar24 | uVar21 << (bVar15 & 0x1f);
        uVar21 = param_3[uVar10 - 2];
        uVar24 = uVar21 >> (bVar14 & 0x1f);
        if ((char)bVar14 < '\0') {
          uVar24 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar10 * 4 + lVar5 + 0x200) =
             uVar22 << (bVar15 & 0x1f) | uVar24;
        uVar10 = uVar10 - 2;
      } while (uVar10 != 0);
    }
  }
  bVar14 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228);
  *(int *)((longlong)auStack_240 + lVar5 + 0x204) = *param_3 << (bVar14 & 0x1f);
  uVar21 = 0;
  if (-1 < *(char *)((longlong)auStack_240 + lVar5 + 0x422f)) {
    uVar21 = uVar9 >> ((byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4224) & 0x1f);
  }
  *(uint *)((longlong)auStack_240 + uVar17 * 4 + lVar5 + 0x2208) = uVar21;
  if (uVar17 != 0) {
    if ((uVar17 & 1) == 0) {
      uVar10 = uVar17;
    }
    else {
      uVar22 = uVar9 << ((byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228) & 0x1f);
      uVar9 = param_2[uVar17 - 1];
      uVar21 = 0;
      if (-1 < *(char *)((longlong)auStack_240 + lVar5 + 0x422f)) {
        uVar21 = uVar9 >> ((byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4224) & 0x1f);
      }
      uVar10 = uVar17 - 1;
      *(uint *)((longlong)auStack_240 + uVar17 * 4 + lVar5 + 0x2204) = uVar21 | uVar22;
    }
    bVar14 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228);
    cVar13 = *(char *)((longlong)auStack_240 + lVar5 + 0x422f);
    uVar3 = *(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4224);
    if (uVar17 != 1) {
      do {
        uVar21 = param_2[uVar10 - 1];
        bVar15 = (byte)uVar3;
        uVar22 = uVar21 >> (bVar15 & 0x1f);
        if (cVar13 < '\0') {
          uVar22 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar10 * 4 + lVar5 + 0x2204) =
             uVar22 | uVar9 << (bVar14 & 0x1f);
        uVar9 = param_2[uVar10 - 2];
        uVar22 = uVar9 >> (bVar15 & 0x1f);
        if (cVar13 < '\0') {
          uVar22 = 0;
        }
        *(uint *)((longlong)auStack_240 + uVar10 * 4 + lVar5 + 0x2200) =
             uVar21 << (bVar14 & 0x1f) | uVar22;
        uVar10 = uVar10 - 2;
      } while (uVar10 != 0);
    }
  }
  *(int *)((longlong)auStack_240 + lVar5 + 0x2204) = *param_2 << (bVar14 & 0x1f);
  lVar6 = uVar27 * 4 + lVar5;
  uVar12 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar27 * 4 + lVar5 + 0x204);
  uVar10 = uVar27 + 1 & 0xfffffffffffffffe;
  lVar18 = (longlong)auStack_240 + uVar27 * -4 + uVar17 * 4 + lVar5 + 0x2208;
  do {
    uVar23 = *(ulonglong *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2204);
    if (uVar23 >> 0x20 == 0) {
      uVar17 = (uVar23 & 0xffffffff) / uVar12;
      uVar23 = (uVar23 & 0xffffffff) % uVar12;
      if (uVar27 == 0) goto LAB_140008c40;
LAB_140008c70:
      do {
        if ((uVar17 >> 0x20 == 0) &&
           (*(uint *)((longlong)auStack_240 + uVar27 * 4 + lVar5 + 0x200) * uVar17 <=
            ((ulonglong)*(uint *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2200) |
            uVar23 << 0x20))) break;
        uVar17 = uVar17 - 1;
        uVar23 = uVar23 + uVar12;
      } while (uVar23 >> 0x20 == 0);
    }
    else {
      uVar17 = uVar23 / uVar12;
      uVar23 = uVar23 % uVar12;
      if (uVar27 != 0) goto LAB_140008c70;
LAB_140008c40:
      do {
        if (uVar17 >> 0x20 == 0) break;
        uVar17 = uVar17 - 1;
        uVar23 = uVar23 + uVar12;
      } while (uVar23 >> 0x20 == 0);
    }
    lVar7 = lVar25 * 4 + lVar5 + 0x1fc4;
    lVar19 = 0;
    uVar23 = 0;
    if (uVar27 == 0) {
LAB_140008d30:
      uVar17 = uVar17 * *(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar5 + 0x204);
      lVar19 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar7 + 0x240) -
               ((uVar17 & 0xffffffff) + lVar19);
      *(int *)((longlong)auStack_240 + uVar23 * 4 + lVar7 + 0x240) = (int)lVar19;
      lVar19 = (ulonglong)*(uint *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2208) -
               ((uVar17 >> 0x20) - (lVar19 >> 0x20));
      *(int *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2208) = (int)lVar19;
    }
    else {
      do {
        uVar20 = *(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar5 + 0x204) * uVar17;
        lVar19 = (ulonglong)*(uint *)(lVar18 + -4 + uVar23 * 4) - ((uVar20 & 0xffffffff) + lVar19);
        *(int *)(lVar18 + -4 + uVar23 * 4) = (int)lVar19;
        uVar11 = *(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar5 + 0x208) * uVar17;
        lVar19 = (ulonglong)*(uint *)(lVar18 + uVar23 * 4) -
                 ((uVar11 & 0xffffffff) + ((uVar20 >> 0x20) - (lVar19 >> 0x20)));
        *(int *)(lVar18 + uVar23 * 4) = (int)lVar19;
        lVar19 = (uVar11 >> 0x20) - (lVar19 >> 0x20);
        uVar23 = uVar23 + 2;
      } while (uVar10 != uVar23);
      if ((uVar27 + 1 & 1) != 0) goto LAB_140008d30;
      lVar19 = (ulonglong)*(uint *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2208) - lVar19;
      *(int *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2208) = (int)lVar19;
    }
    if (lVar19 < 0) {
      uVar17 = 0;
      uVar23 = 0;
      if (uVar27 == 0) {
LAB_140008be0:
        uVar17 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar5 + 0x204) +
                 (ulonglong)*(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar7 + 0x240) + uVar17;
        *(int *)((longlong)auStack_240 + uVar23 * 4 + lVar7 + 0x240) = (int)uVar17;
        uVar17 = uVar17 >> 0x20;
      }
      else {
        do {
          uVar17 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar5 + 0x204) +
                   *(uint *)(lVar18 + -4 + uVar23 * 4) + uVar17;
          *(int *)(lVar18 + -4 + uVar23 * 4) = (int)uVar17;
          uVar17 = (ulonglong)*(uint *)((longlong)auStack_240 + uVar23 * 4 + lVar5 + 0x208) +
                   (ulonglong)*(uint *)(lVar18 + uVar23 * 4) + (uVar17 >> 0x20);
          *(int *)(lVar18 + uVar23 * 4) = (int)uVar17;
          uVar17 = uVar17 >> 0x20;
          uVar23 = uVar23 + 2;
        } while (uVar10 != uVar23);
        if ((uVar27 + 1 & 1) != 0) goto LAB_140008be0;
      }
      piVar1 = (int *)((longlong)auStack_240 + lVar25 * 4 + lVar6 + 0x2208);
      *piVar1 = *piVar1 + (int)uVar17;
    }
    lVar18 = lVar18 + -4;
    bVar28 = lVar25 != 0;
    lVar25 = lVar25 + -1;
  } while (bVar28);
  uVar21 = *(uint *)((longlong)auStack_240 + lVar5 + 0x2204);
  uVar12 = 0;
  if (uVar27 == 0) {
    param_1 = *(undefined8 **)((longlong)auStack_240 + lVar5 + 0x4218);
    lVar25 = *(longlong *)((longlong)auStack_240 + lVar5 + 0x4210);
    bVar14 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228);
    cVar13 = *(char *)((longlong)auStack_240 + lVar5 + 0x422f);
    bVar15 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4224);
LAB_140008e89:
    uVar9 = 0;
    if (-1 < cVar13) {
      uVar9 = *(int *)((longlong)auStack_240 + uVar12 * 4 + lVar5 + 0x2208) << (bVar15 & 0x1f);
    }
    *(uint *)((longlong)param_1 + uVar12 * 4) = uVar9 | uVar21 >> (bVar14 & 0x1f);
  }
  else {
    param_1 = *(undefined8 **)((longlong)auStack_240 + lVar5 + 0x4218);
    lVar25 = *(longlong *)((longlong)auStack_240 + lVar5 + 0x4210);
    bVar14 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4228);
    cVar13 = *(char *)((longlong)auStack_240 + lVar5 + 0x422f);
    bVar15 = (byte)*(undefined4 *)((longlong)auStack_240 + lVar5 + 0x4224);
    do {
      uVar9 = *(uint *)((longlong)auStack_240 + uVar12 * 4 + lVar5 + 0x2208);
      uVar22 = uVar9 << (bVar15 & 0x1f);
      if (cVar13 < '\0') {
        uVar22 = 0;
      }
      *(uint *)((longlong)param_1 + uVar12 * 4) = uVar22 | uVar21 >> (bVar14 & 0x1f);
      uVar21 = *(uint *)((longlong)auStack_240 + uVar12 * 4 + lVar5 + 0x220c);
      uVar22 = uVar21 << (bVar15 & 0x1f);
      if (cVar13 < '\0') {
        uVar22 = 0;
      }
      *(uint *)((longlong)param_1 + uVar12 * 4 + 4) = uVar9 >> (bVar14 & 0x1f) | uVar22;
      uVar12 = uVar12 + 2;
    } while (uVar10 != uVar12);
    if ((uVar27 + 1 & 1) != 0) goto LAB_140008e89;
  }
  *(uint *)((longlong)param_1 + uVar27 * 4) =
       *(uint *)((longlong)auStack_240 + uVar27 * 4 + lVar5 + 0x2204) >> (bVar14 & 0x1f);
  uVar10 = *(ulonglong *)((longlong)auStack_240 + lVar5 + 0x4208);
  iVar26 = *(int *)((longlong)auStack_240 + lVar5 + 0x4220);
joined_r0x000140008ec8:
  if (iVar26 < 0) {
    if (lVar25 == 0) {
      bVar28 = true;
      uVar12 = 0;
    }
    else {
      bVar28 = true;
      uVar12 = 0;
      do {
        uVar21 = *(uint *)((longlong)param_1 + uVar12 * 4 + 4);
        uVar9 = ~*(uint *)((longlong)param_1 + uVar12 * 4);
        *(uint *)((longlong)param_1 + uVar12 * 4) = bVar28 + uVar9;
        uVar21 = ~uVar21;
        uVar9 = (uint)CARRY4((uint)bVar28,uVar9);
        bVar28 = CARRY4(uVar21,uVar9);
        *(uint *)((longlong)param_1 + uVar12 * 4 + 4) = uVar21 + uVar9;
        uVar12 = uVar12 + 2;
      } while (((uint)uVar10 & 0x1ffe) != uVar12);
      if ((uVar10 & 1) == 0) {
        return;
      }
    }
    *(uint *)((longlong)param_1 + uVar12 * 4) =
         (uint)bVar28 + ~*(uint *)((longlong)param_1 + uVar12 * 4);
  }
  return;
}

