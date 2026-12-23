
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

undefined1 __cdecl __umodei4(uchar *param_1,uchar *param_2,uchar *param_3,ulong64 param_4)

{
  short sVar1;
  int iVar2;
  ushort uVar3;
  uint uVar4;
  uchar *puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  byte bVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  uint *puVar15;
  byte bVar16;
  byte bVar17;
  ulonglong uVar18;
  bool bVar19;
  uint auStack_4068 [2048];
  ulonglong uStack_2068;
  uint local_205c [2053];
  undefined8 local_48;
  
  if (param_4 == 0) {
    uVar4 = 1;
  }
  else {
    uVar3 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar12 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 0x10;
    if (uVar12 < 0x10) {
      uVar4 = uVar12;
    }
  }
  uVar4 = -uVar4 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0))
                   + uVar4) - 1;
  uVar12 = uVar4 & 0xffff;
  uVar18 = (ulonglong)uVar12;
  uVar8 = (ulonglong)(uVar12 >> 2);
  if ((short)uVar4 != 0) {
    uVar4 = (uint)(uVar18 - 4);
    puVar5 = param_1;
    if ((~uVar4 & 0x1c) != 0) {
      uVar14 = (ulonglong)(((uint)(uVar18 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        puVar5[0] = '\0';
        puVar5[1] = '\0';
        puVar5[2] = '\0';
        puVar5[3] = '\0';
        puVar5 = puVar5 + 4;
        uVar14 = uVar14 - 1;
      } while (uVar14 != 0);
    }
    if (0x1b < uVar4) {
      do {
        puVar5[0] = '\0';
        puVar5[1] = '\0';
        puVar5[2] = '\0';
        puVar5[3] = '\0';
        puVar5[4] = '\0';
        puVar5[5] = '\0';
        puVar5[6] = '\0';
        puVar5[7] = '\0';
        puVar5[8] = '\0';
        puVar5[9] = '\0';
        puVar5[10] = '\0';
        puVar5[0xb] = '\0';
        puVar5[0xc] = '\0';
        puVar5[0xd] = '\0';
        puVar5[0xe] = '\0';
        puVar5[0xf] = '\0';
        puVar5[0x10] = '\0';
        puVar5[0x11] = '\0';
        puVar5[0x12] = '\0';
        puVar5[0x13] = '\0';
        puVar5[0x14] = '\0';
        puVar5[0x15] = '\0';
        puVar5[0x16] = '\0';
        puVar5[0x17] = '\0';
        puVar5[0x18] = '\0';
        puVar5[0x19] = '\0';
        puVar5[0x1a] = '\0';
        puVar5[0x1b] = '\0';
        puVar5[0x1c] = '\0';
        puVar5[0x1d] = '\0';
        puVar5[0x1e] = '\0';
        puVar5[0x1f] = '\0';
        puVar5 = puVar5 + 0x20;
      } while (puVar5 != param_1 + uVar18);
    }
  }
  uVar14 = uVar8 - 1;
  uVar4 = *(uint *)(param_2 + uVar8 * 4 + -4);
  uVar6 = uVar14;
  if (uVar4 == 0) {
    do {
      if (uVar6 == 0) goto LAB_140006625;
      uVar4 = *(uint *)(param_2 + uVar6 * 4 + -4);
      uVar6 = uVar6 - 1;
    } while (uVar4 == 0);
  }
  uVar12 = *(uint *)(param_3 + uVar8 * 4 + -4);
  while (uVar12 == 0) {
    lVar9 = uVar14 * 4;
    uVar14 = uVar14 - 1;
    uVar12 = *(uint *)(param_3 + lVar9 + -4);
  }
  lVar9 = uVar6 - uVar14;
  if (uVar6 < uVar14) {
    if (uVar18 != 0) {
      uVar6 = 0;
      do {
        param_1[uVar6] = param_2[uVar6];
        uVar6 = uVar6 + 1;
      } while (uVar6 < uVar18);
    }
    goto LAB_140006625;
  }
  iVar2 = 0x1f;
  if (uVar12 != 0) {
    for (; uVar12 >> iVar2 == 0; iVar2 = iVar2 + -1) {
    }
  }
  bVar11 = (byte)iVar2 ^ 0x1f;
  bVar16 = (char)((' ' - bVar11) * '\x04') >> 2;
  local_48 = (ulonglong)bVar16 << 0x38;
  bVar17 = bVar16;
  if (uVar14 != 0) {
    if ((char)bVar16 < '\0') {
      uVar8 = uVar14 & 3;
      uVar18 = uVar14;
      if (uVar8 != 0) {
        do {
          auStack_4068[uVar18 + 3] = *(int *)(param_3 + uVar18 * 4) << (bVar11 & 0x1f);
          uVar18 = uVar18 - 1;
          uVar8 = uVar8 - 1;
        } while (uVar8 != 0);
      }
      if (3 < uVar14) {
        do {
          auStack_4068[uVar18 + 3] = *(int *)(param_3 + uVar18 * 4) << (bVar11 & 0x1f);
          auStack_4068[uVar18 + 2] = *(int *)(param_3 + uVar18 * 4 + -4) << (bVar11 & 0x1f);
          auStack_4068[uVar18 + 1] = *(int *)(param_3 + uVar18 * 4 + -8) << (bVar11 & 0x1f);
          auStack_4068[uVar18] = *(int *)(param_3 + uVar18 * 4 + -0xc) << (bVar11 & 0x1f);
          uVar18 = uVar18 - 4;
        } while (uVar18 != 0);
      }
    }
    else {
      local_48 = CONCAT44(local_48._4_4_,(int)(char)bVar16);
      uVar12 = *(uint *)(param_3 + uVar14 * 4);
      uVar18 = uVar14;
      if ((uVar14 & 1) != 0) {
        uVar13 = uVar12 << (bVar11 & 0x1f);
        uVar12 = *(uint *)(param_3 + uVar14 * 4 + -4);
        auStack_4068[uVar14 + 3] = uVar12 >> (bVar16 & 0x1f) | uVar13;
        uVar18 = uVar14 - 1;
      }
      if (uVar14 != 1) {
        do {
          uVar13 = *(uint *)(param_3 + uVar18 * 4 + -4);
          auStack_4068[uVar18 + 3] = uVar13 >> (bVar16 & 0x1f) | uVar12 << (bVar11 & 0x1f);
          uVar12 = *(uint *)(param_3 + uVar18 * 4 + -8);
          auStack_4068[uVar18 + 2] = uVar12 >> (bVar16 & 0x1f) | uVar13 << (bVar11 & 0x1f);
          uVar18 = uVar18 - 2;
        } while (uVar18 != 0);
        goto LAB_140006109;
      }
    }
    bVar17 = local_48._7_1_;
  }
LAB_140006109:
  auStack_4068[3] = *(int *)param_3 << (bVar11 & 0x1f);
  uVar12 = 0;
  if (-1 < (char)bVar17) {
    uVar12 = uVar4 >> (bVar16 & 0x1f);
  }
  local_205c[uVar6 + 1] = uVar12;
  if (uVar6 != 0) {
    if (local_48 < 0) {
      uVar8 = uVar6 & 3;
      uVar18 = uVar6;
      if (uVar8 != 0) {
        do {
          *(int *)((longlong)&uStack_2068 + (uVar18 + 3) * 4) =
               *(int *)(param_2 + uVar18 * 4) << (bVar11 & 0x1f);
          uVar18 = uVar18 - 1;
          uVar8 = uVar8 - 1;
        } while (uVar8 != 0);
      }
      if (3 < uVar6) {
        do {
          *(int *)((longlong)&uStack_2068 + (uVar18 + 3) * 4) =
               *(int *)(param_2 + uVar18 * 4) << (bVar11 & 0x1f);
          *(int *)((longlong)&uStack_2068 + (uVar18 + 2) * 4) =
               *(int *)(param_2 + uVar18 * 4 + -4) << (bVar11 & 0x1f);
          *(int *)((longlong)&uStack_2068 + (uVar18 + 1) * 4) =
               *(int *)(param_2 + uVar18 * 4 + -8) << (bVar11 & 0x1f);
          *(int *)((longlong)&uStack_2068 + uVar18 * 4) =
               *(int *)(param_2 + uVar18 * 4 + -0xc) << (bVar11 & 0x1f);
          uVar18 = uVar18 - 4;
        } while (uVar18 != 0);
      }
    }
    else {
      uVar18 = uVar6;
      if ((uVar6 & 1) != 0) {
        uVar12 = uVar4 << (bVar11 & 0x1f);
        uVar4 = *(uint *)(param_2 + uVar6 * 4 + -4);
        *(uint *)((longlong)&uStack_2068 + (uVar6 + 3) * 4) = uVar4 >> (bVar16 & 0x1f) | uVar12;
        uVar18 = uVar6 - 1;
      }
      if (uVar6 != 1) {
        do {
          uVar12 = *(uint *)(param_2 + uVar18 * 4 + -4);
          *(uint *)((longlong)&uStack_2068 + (uVar18 + 3) * 4) =
               uVar12 >> (bVar16 & 0x1f) | uVar4 << (bVar11 & 0x1f);
          uVar4 = *(uint *)(param_2 + uVar18 * 4 + -8);
          *(uint *)((longlong)&uStack_2068 + (uVar18 + 2) * 4) =
               uVar4 >> (bVar16 & 0x1f) | uVar12 << (bVar11 & 0x1f);
          uVar18 = uVar18 - 2;
        } while (uVar18 != 0);
      }
    }
  }
  local_205c[0] = *(int *)param_2 << (bVar11 & 0x1f);
  uVar8 = (ulonglong)auStack_4068[uVar14 + 3];
  uVar18 = uVar14 + 1 & 0xfffffffffffffffe;
  puVar15 = local_205c + (uVar6 - uVar14) + 1;
  do {
    uVar6 = *(ulonglong *)((longlong)&uStack_2068 + (uVar14 + lVar9 + 3) * 4);
    if (uVar6 >> 0x20 == 0) {
      uVar7 = (uVar6 & 0xffffffff) / uVar8;
      uVar6 = (uVar6 & 0xffffffff) % uVar8;
      if (uVar14 == 0) goto LAB_140006320;
LAB_140006350:
      do {
        if ((uVar7 >> 0x20 == 0) &&
           (auStack_4068[uVar14 + 2] * uVar7 <=
            ((ulonglong)*(uint *)((longlong)&uStack_2068 + (uVar14 + lVar9 + 2) * 4) | uVar6 << 0x20
            ))) break;
        uVar7 = uVar7 - 1;
        uVar6 = uVar6 + uVar8;
      } while (uVar6 >> 0x20 == 0);
    }
    else {
      uVar7 = uVar6 / uVar8;
      uVar6 = uVar6 % uVar8;
      if (uVar14 != 0) goto LAB_140006350;
LAB_140006320:
      do {
        if (uVar7 >> 0x20 == 0) break;
        uVar7 = uVar7 - 1;
        uVar6 = uVar6 + uVar8;
      } while (uVar6 >> 0x20 == 0);
    }
    lVar10 = 0;
    uVar6 = 0;
    if (uVar14 == 0) {
LAB_140006410:
      uVar4 = auStack_4068[uVar6 + 3];
      lVar10 = (ulonglong)*(uint *)((longlong)&uStack_2068 + (lVar9 + uVar6 + 3) * 4) -
               ((uVar7 * uVar4 & 0xffffffff) + lVar10);
      *(int *)((longlong)&uStack_2068 + (lVar9 + uVar6 + 3) * 4) = (int)lVar10;
      lVar10 = (ulonglong)local_205c[uVar14 + lVar9 + 1] -
               ((uVar7 * uVar4 >> 0x20) - (lVar10 >> 0x20));
      local_205c[uVar14 + lVar9 + 1] = (uint)lVar10;
    }
    else {
      do {
        uVar4 = auStack_4068[uVar6 + 3];
        uVar12 = puVar15[uVar6];
        lVar10 = (ulonglong)puVar15[uVar6 - 1] - ((uVar4 * uVar7 & 0xffffffff) + lVar10);
        puVar15[uVar6 - 1] = (uint)lVar10;
        uVar13 = auStack_4068[uVar6 + 4];
        lVar10 = (ulonglong)uVar12 -
                 ((uVar13 * uVar7 & 0xffffffff) + ((uVar4 * uVar7 >> 0x20) - (lVar10 >> 0x20)));
        puVar15[uVar6] = (uint)lVar10;
        lVar10 = (uVar13 * uVar7 >> 0x20) - (lVar10 >> 0x20);
        uVar6 = uVar6 + 2;
      } while (uVar18 != uVar6);
      if ((uVar14 + 1 & 1) != 0) goto LAB_140006410;
      lVar10 = (ulonglong)local_205c[uVar14 + lVar9 + 1] - lVar10;
      local_205c[uVar14 + lVar9 + 1] = (uint)lVar10;
    }
    if (lVar10 < 0) {
      uVar7 = 0;
      uVar6 = 0;
      if (uVar14 == 0) {
LAB_1400062c0:
        uVar7 = (ulonglong)auStack_4068[uVar6 + 3] +
                (ulonglong)*(uint *)((longlong)&uStack_2068 + (lVar9 + uVar6 + 3) * 4) + uVar7;
        *(int *)((longlong)&uStack_2068 + (lVar9 + uVar6 + 3) * 4) = (int)uVar7;
        uVar7 = uVar7 >> 0x20;
      }
      else {
        do {
          uVar4 = puVar15[uVar6];
          uVar7 = (ulonglong)auStack_4068[uVar6 + 3] + puVar15[uVar6 - 1] + uVar7;
          puVar15[uVar6 - 1] = (uint)uVar7;
          uVar7 = (ulonglong)auStack_4068[uVar6 + 4] + (ulonglong)uVar4 + (uVar7 >> 0x20);
          puVar15[uVar6] = (uint)uVar7;
          uVar7 = uVar7 >> 0x20;
          uVar6 = uVar6 + 2;
        } while (uVar18 != uVar6);
        if ((uVar14 + 1 & 1) != 0) goto LAB_1400062c0;
      }
      local_205c[uVar14 + lVar9 + 1] = local_205c[uVar14 + lVar9 + 1] + (int)uVar7;
    }
    puVar15 = puVar15 + -1;
    bVar19 = lVar9 != 0;
    lVar9 = lVar9 + -1;
  } while (bVar19);
  if (local_48 < 0) {
    uVar18 = (ulonglong)((uint)(uVar14 + 1) & 3);
    if (uVar14 < 3) {
      uVar8 = 0;
    }
    else {
      uVar8 = 0;
      do {
        *(uint *)(param_1 + uVar8 * 4) =
             *(uint *)((longlong)&uStack_2068 + (uVar8 + 3) * 4) >> (bVar11 & 0x1f);
        *(uint *)(param_1 + uVar8 * 4 + 4) = local_205c[uVar8 + 1] >> (bVar11 & 0x1f);
        *(uint *)(param_1 + uVar8 * 4 + 8) = local_205c[uVar8 + 2] >> (bVar11 & 0x1f);
        *(uint *)(param_1 + uVar8 * 4 + 0xc) = local_205c[uVar8 + 3] >> (bVar11 & 0x1f);
        uVar8 = uVar8 + 4;
      } while ((uVar14 + 1 & 0xfffffffffffffffc) != uVar8);
      if (uVar18 == 0) goto LAB_140006616;
    }
    uVar6 = 0;
    do {
      *(uint *)(param_1 + uVar6 * 4 + uVar8 * 4) =
           *(uint *)((longlong)&uStack_2068 + (uVar8 + uVar6 + 3) * 4) >> (bVar11 & 0x1f);
      uVar6 = uVar6 + 1;
    } while (uVar18 != uVar6);
  }
  else {
    if (uVar14 == 0) {
      uVar8 = 0;
    }
    else {
      uVar8 = 0;
      do {
        uVar4 = local_205c[uVar8 + 1];
        *(uint *)(param_1 + uVar8 * 4) = uVar4 << (bVar16 & 0x1f) | local_205c[0] >> (bVar11 & 0x1f)
        ;
        local_205c[0] = local_205c[uVar8 + 2];
        *(uint *)(param_1 + uVar8 * 4 + 4) =
             local_205c[0] << (bVar16 & 0x1f) | uVar4 >> (bVar11 & 0x1f);
        uVar8 = uVar8 + 2;
      } while (uVar18 != uVar8);
      if ((uVar14 + 1 & 1) == 0) goto LAB_140006616;
    }
    *(uint *)(param_1 + uVar8 * 4) =
         local_205c[uVar8 + 1] << (bVar16 & 0x1f) | local_205c[0] >> (bVar11 & 0x1f);
  }
LAB_140006616:
  uVar4 = *(uint *)((longlong)&uStack_2068 + (uVar14 + 3) * 4) >> (bVar11 & 0x1f);
  uVar6 = (ulonglong)uVar4;
  *(uint *)(param_1 + uVar14 * 4) = uVar4;
LAB_140006625:
  return (char)uVar6;
}

