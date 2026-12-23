
ulonglong FUN_1400424e0(byte *param_1,uint param_2,byte *param_3,longlong *param_4)

{
  ulonglong uVar1;
  char cVar2;
  ushort uVar3;
  ushort uVar4;
  longlong lVar5;
  longlong lVar6;
  undefined8 *puVar7;
  byte bVar8;
  ushort uVar9;
  int iVar10;
  ulonglong uVar11;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  undefined4 extraout_var_01;
  undefined4 extraout_var_02;
  undefined4 extraout_var_03;
  char *pcVar12;
  undefined4 extraout_var_04;
  int iVar13;
  uint uVar14;
  longlong lVar15;
  byte *pbVar16;
  uint uVar17;
  longlong lVar18;
  undefined1 *puVar19;
  ulonglong uVar20;
  uint *******pppppppuVar21;
  longlong lVar22;
  longlong lVar23;
  longlong lVar24;
  bool bVar25;
  undefined1 local_80 [16];
  uint local_70;
  ushort local_6c;
  ushort local_6a;
  uint *local_68;
  uint local_5c;
  longlong local_58;
  int local_4c;
  undefined4 local_48;
  uint local_44;
  
  lVar22 = *(longlong *)(param_1 + 8);
  lVar5 = *(longlong *)(lVar22 + 8);
  if (*param_1 == 3) {
    uVar11 = FUN_140045e00(param_1);
    if ((int)uVar11 != 0) {
      return uVar11;
    }
    if (*param_1 != 0) {
      return 0;
    }
  }
  local_4c = (int)(char)param_1[0x54];
  uVar3 = *(ushort *)(param_1 + 0x56);
  uVar20 = (ulonglong)uVar3;
  lVar6 = *(longlong *)(param_1 + 0x88);
  uVar11 = (ulonglong)*(ushort *)(lVar6 + 0x1a);
  lVar23 = (ulonglong)
           (CONCAT11(*(undefined1 *)(*(longlong *)(lVar6 + 0x60) + uVar20 * 2),
                     *(undefined1 *)(*(longlong *)(lVar6 + 0x60) + 1 + uVar20 * 2)) &
           *(ushort *)(lVar6 + 0x1a)) + *(longlong *)(lVar6 + 0x50);
  if (*(int *)(lVar6 + 0x14) < 0) {
    iVar13 = FUN_140047f50(lVar6);
    uVar11 = 0;
    if (iVar13 != 0) {
      return 0xb;
    }
  }
  local_48 = (undefined4)CONCAT71((int7)(uVar11 >> 8),1);
  if ((param_2 & 2) == 0) {
LAB_140042746:
    cVar2 = *(char *)(lVar6 + 8);
  }
  else {
    if (*(char *)(lVar6 + 8) == '\0') {
LAB_140042736:
      uVar17 = FUN_14002d140((longlong)param_1);
      if (uVar17 != 0) {
        return CONCAT44(extraout_var,uVar17);
      }
      goto LAB_140042746;
    }
    lVar15 = lVar23 + (ulonglong)*(byte *)(lVar6 + 10);
    bVar8 = *(byte *)(lVar23 + (ulonglong)*(byte *)(lVar6 + 10));
    uVar17 = (uint)bVar8;
    if ((char)bVar8 < '\0') {
      uVar17 = *(byte *)(lVar15 + 1) & 0x7f | (bVar8 & 0x7f) << 7;
      lVar18 = 1;
      if ((char)*(byte *)(lVar15 + 1) < '\0') {
        uVar17 = *(byte *)(lVar15 + 2) & 0x7f | uVar17 << 7;
        lVar18 = 2;
        if ((char)*(byte *)(lVar15 + 2) < '\0') {
          uVar17 = *(byte *)(lVar15 + 3) & 0x7f | uVar17 << 7;
          lVar18 = 3;
          if ((char)*(byte *)(lVar15 + 3) < '\0') {
            uVar17 = *(byte *)(lVar15 + 4) & 0x7f | uVar17 << 7;
            lVar18 = 4;
            if ((char)*(byte *)(lVar15 + 4) < '\0') {
              uVar17 = *(byte *)(lVar15 + 5) & 0x7f | uVar17 << 7;
              lVar18 = 5;
              if ((char)*(byte *)(lVar15 + 5) < '\0') {
                uVar17 = *(byte *)(lVar15 + 6) & 0x7f | uVar17 << 7;
                lVar18 = 6;
                if ((char)*(byte *)(lVar15 + 6) < '\0') {
                  uVar17 = *(byte *)(lVar15 + 7) & 0x7f | uVar17 << 7;
                  lVar18 = 7;
                  if ((char)*(byte *)(lVar15 + 7) < '\0') {
                    uVar17 = uVar17 << 7 | *(byte *)(lVar15 + 8) & 0x7f;
                    lVar18 = 8;
                  }
                }
              }
            }
          }
        }
      }
      lVar15 = lVar15 + lVar18;
      if (*(char *)(lVar6 + 1) == '\0') goto LAB_1400426bb;
LAB_140042592:
      uVar11 = 1;
      do {
        uVar1 = uVar11 + 1;
        if (-1 < *(char *)(lVar15 + uVar11)) break;
        bVar25 = uVar11 < 9;
        uVar11 = uVar1;
      } while (bVar25);
      iVar13 = (int)lVar15 + (int)uVar1;
    }
    else {
      if (*(char *)(lVar6 + 1) != '\0') goto LAB_140042592;
LAB_1400426bb:
      iVar13 = (int)lVar15 + 1;
    }
    param_3 = (byte *)(ulonglong)*(uint *)(lVar6 + 0x14);
    uVar9 = *(ushort *)(lVar6 + 0xe);
    param_4 = (longlong *)(ulonglong)uVar9;
    if (uVar9 < uVar17) {
      uVar4 = *(ushort *)(lVar6 + 0x10);
      uVar17 = (uVar17 - uVar4) % (*(int *)(*(longlong *)(lVar6 + 0x48) + 0x38) - 4U) + (uint)uVar4;
      if (uVar9 < uVar17) {
        uVar17 = (uint)uVar4;
      }
      uVar14 = (iVar13 - (int)lVar23) + uVar17 + 4;
    }
    else {
      uVar17 = uVar17 + (iVar13 - (int)lVar23);
      uVar14 = 4;
      if (4 < uVar17) {
        uVar14 = uVar17;
      }
    }
    if (((int)((uint)(*(int *)(lVar5 + 0x38) * 2) / 3) <
         (int)((uVar14 & 0xffff) + *(uint *)(lVar6 + 0x14) + 2)) || (*(short *)(lVar6 + 0x18) == 1))
    goto LAB_140042736;
    local_48 = 0;
    cVar2 = *(char *)(lVar6 + 8);
  }
  if (cVar2 == '\0') {
    param_1[1] = param_1[1] & 0xf1;
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    if (((*param_1 == 0) && (*(short *)(param_1 + 0x56) != 0)) &&
       (*(char *)(*(longlong *)(param_1 + 0x88) + 8) != '\0')) {
      *(short *)(param_1 + 0x56) = *(short *)(param_1 + 0x56) + -1;
    }
    else {
      uVar11 = FUN_140047af0(param_1);
      if ((int)uVar11 != 0) {
        return uVar11;
      }
    }
  }
  if ((param_1[1] & 0x20) != 0) {
    pbVar16 = *(byte **)(lVar5 + 0x10);
    if (pbVar16 == (byte *)0x0) {
LAB_1400427a1:
      param_1[1] = param_1[1] & 0xdf;
    }
    else {
      iVar13 = *(int *)(param_1 + 0x50);
      do {
        if ((pbVar16 != param_1) && ((iVar13 == 0 || (*(int *)(pbVar16 + 0x50) == iVar13)))) {
          param_3 = param_1;
          uVar17 = FUN_14002cfc0(pbVar16,iVar13,param_1);
          if (uVar17 != 0) {
            return CONCAT44(extraout_var_00,uVar17);
          }
          local_44 = 0;
          goto LAB_1400427ad;
        }
        pbVar16 = *(byte **)(pbVar16 + 0x28);
      } while (pbVar16 != (byte *)0x0);
      if (param_1 != (byte *)0x0) goto LAB_1400427a1;
    }
    local_44 = 0;
  }
LAB_1400427ad:
  if ((*(longlong *)(param_1 + 0x80) == 0) && (*(char *)(lVar22 + 0x13) != '\0')) {
    iVar13 = *(int *)(param_1 + 0x50);
    lVar15 = *(longlong *)(param_1 + 0x30);
    *(undefined1 *)(lVar22 + 0x13) = 0;
    for (puVar19 = *(undefined1 **)(*(longlong *)(lVar22 + 8) + 0x10); puVar19 != (undefined1 *)0x0;
        puVar19 = *(undefined1 **)(puVar19 + 0x28)) {
      if ((((puVar19[1] & 0x10) != 0) &&
          (*(undefined1 *)(lVar22 + 0x13) = 1, *(int *)(puVar19 + 0x50) == iVar13)) &&
         (*(longlong *)(puVar19 + 0x30) == lVar15)) {
        *puVar19 = 1;
      }
    }
  }
  lVar22 = *(longlong *)(lVar6 + 0x70);
  lVar15 = *(longlong *)(lVar22 + 0x28);
  if (((*(byte *)(lVar22 + 0x34) & 4) == 0) || (*(uint *)(lVar15 + 0x20) < *(uint *)(lVar22 + 0x30))
     ) {
    if (*(uint *)(lVar15 + 0x30) != 0) {
      return (ulonglong)*(uint *)(lVar15 + 0x30);
    }
    if (*(uint *)(lVar15 + 0xc0) < *(uint *)(lVar15 + 0xb8)) {
      uVar17 = FUN_14002c000(lVar22);
      uVar11 = CONCAT44(extraout_var_01,uVar17);
    }
    else {
      uVar17 = FUN_14002c390(lVar22,lVar15,param_3,param_4);
      uVar11 = CONCAT44(extraout_var_03,uVar17);
    }
  }
  else {
    if (*(int *)(lVar15 + 0x80) == 0) goto LAB_1400428c5;
    uVar17 = FUN_1400225b0(lVar22);
    uVar11 = CONCAT44(extraout_var_02,uVar17);
  }
  if (uVar17 != 0) {
    return uVar11;
  }
LAB_1400428c5:
  (**(code **)(lVar6 + 0x80))(lVar6,lVar23,local_80);
  uVar17 = 0;
  if (local_70 != local_6c) {
    uVar17 = FUN_140046a30(lVar6,lVar23,(longlong)local_80);
  }
  pcVar12 = (char *)(ulonglong)local_6a;
  pppppppuVar21 = (uint *******)&local_44;
  local_44 = uVar17;
  FUN_140048120(lVar6,(uint)uVar3,(uint)local_6a,(int *)pppppppuVar21);
  iVar13 = local_4c;
  if (local_44 != 0) {
    return (ulonglong)local_44;
  }
  lVar22 = (longlong)local_4c;
  if (*(char *)(lVar6 + 8) == '\0') {
    lVar23 = *(longlong *)(param_1 + 0x88);
    if (*(int *)(lVar23 + 0x14) < 0) {
      local_58 = lVar23;
      iVar10 = FUN_140047f50(lVar23);
      lVar23 = local_58;
      if (iVar10 != 0) {
        return CONCAT44(extraout_var_04,iVar10);
      }
    }
    pbVar16 = param_1 + 0x88;
    if (iVar13 < (char)param_1[0x54] + -1) {
      pbVar16 = param_1 + lVar22 * 8 + 0x98;
    }
    lVar15 = (ulonglong)
             *(byte *)(*(longlong *)(lVar23 + 0x60) + -2 + (ulonglong)*(ushort *)(lVar23 + 0x18) * 2
                      ) << 8;
    uVar17 = ((uint)*(byte *)(*(longlong *)(lVar23 + 0x60) + -1 +
                             (ulonglong)*(ushort *)(lVar23 + 0x18) * 2) | (uint)lVar15) &
             (uint)*(ushort *)(lVar23 + 0x1a);
    if (uVar17 < 4) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x12495);
      return 0xb;
    }
    local_5c = *(uint *)(*(longlong *)pbVar16 + 4);
    lVar24 = (ulonglong)uVar17 + *(longlong *)(lVar23 + 0x50);
    lVar18 = lVar24;
    local_58 = lVar22;
    uVar9 = (**(code **)(lVar23 + 0x78))();
    pcVar12 = (char *)(ulonglong)uVar9;
    local_68 = *(uint **)(lVar5 + 0x88);
    local_44 = FUN_14000bb90(*(longlong *)(lVar23 + 0x70),lVar18,lVar15,(longlong *)pbVar16);
    if (local_44 == 0) {
      FUN_140048250(lVar6,(uint)uVar3,(uint *)(lVar24 + -4),(longlong *)(ulonglong)(uVar9 + 4),
                    local_68,local_5c,&local_44);
    }
    uVar17 = *(ushort *)(lVar23 + 0x18) - 1;
    uVar20 = (ulonglong)uVar17;
    pppppppuVar21 = (uint *******)&local_44;
    FUN_140048120(lVar23,uVar17,(uint)uVar9,(int *)pppppppuVar21);
    lVar22 = local_58;
    if (local_44 != 0) {
      return (ulonglong)local_44;
    }
  }
  uVar11 = FUN_140048590((char *)param_1,uVar20,pcVar12,pppppppuVar21);
  if ((int)uVar11 == 0) {
    if ((char)lVar22 < (char)param_1[0x54]) {
      FUN_14002dab0(*(longlong *)(param_1 + 0x88));
      iVar13 = local_4c;
      bVar8 = param_1[0x54] - 1;
      param_1[0x54] = bVar8;
      if ((char)lVar22 < (char)bVar8) {
        do {
          param_1[0x54] = bVar8 - 1;
          if (*(longlong *)(param_1 + (longlong)(char)bVar8 * 8 + 0x90) != 0) {
            puVar7 = *(undefined8 **)
                      (*(longlong *)(param_1 + (longlong)(char)bVar8 * 8 + 0x90) + 0x70);
            if ((*(byte *)((longlong)puVar7 + 0x34) & 0x20) == 0) {
              FUN_1400208a0(puVar7);
            }
            else {
              lVar22 = puVar7[5];
              *(int *)(lVar22 + 0x98) = *(int *)(lVar22 + 0x98) + -1;
              puVar7[4] = *(undefined8 *)(lVar22 + 0xa8);
              *(undefined8 **)(lVar22 + 0xa8) = puVar7;
              uVar20 = (ulonglong)(*(int *)(puVar7 + 6) - 1) * *(longlong *)(lVar22 + 0xc0);
              pcVar12 = (char *)puVar7[1];
              pppppppuVar21 = (uint *******)**(longlong **)(lVar22 + 0x48);
              (*(code *)pppppppuVar21[0x12])(*(longlong **)(lVar22 + 0x48));
            }
          }
          bVar8 = param_1[0x54];
        } while ((char)iVar13 < (char)bVar8);
      }
      *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(param_1 + (longlong)(char)bVar8 * 8 + 0x90);
      uVar11 = FUN_140048590((char *)param_1,uVar20,pcVar12,pppppppuVar21);
      if ((int)uVar11 != 0) {
        return uVar11;
      }
    }
    if ((char)local_48 == '\0') {
      *param_1 = 2;
      uVar9 = *(ushort *)(lVar6 + 0x18);
      if (uVar3 < uVar9) {
        param_1[4] = 1;
        param_1[5] = 0;
        param_1[6] = 0;
        param_1[7] = 0;
      }
      else {
        param_1[4] = 0xff;
        param_1[5] = 0xff;
        param_1[6] = 0xff;
        param_1[7] = 0xff;
        *(ushort *)(param_1 + 0x56) = uVar9 - 1;
      }
      uVar11 = 0;
    }
    else {
      uVar20 = FUN_140046290(param_1);
      if ((param_2 & 2) != 0) {
        FUN_14002d050((longlong)param_1);
        *param_1 = 3;
      }
      uVar11 = 0;
      if ((int)uVar20 != 0x10) {
        uVar11 = uVar20 & 0xffffffff;
      }
    }
  }
  return uVar11;
}

