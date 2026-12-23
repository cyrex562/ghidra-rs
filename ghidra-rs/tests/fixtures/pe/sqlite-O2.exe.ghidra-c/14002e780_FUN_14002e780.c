
ulonglong FUN_14002e780(longlong *param_1,char *param_2,ulonglong param_3,longlong *param_4,
                       uint param_5,int param_6)

{
  int *piVar1;
  undefined1 (*pauVar2) [16];
  byte *pbVar3;
  undefined8 *puVar4;
  longlong lVar5;
  char *pcVar6;
  bool bVar7;
  byte bVar8;
  short sVar9;
  ushort uVar10;
  uint uVar11;
  uint uVar12;
  longlong *plVar13;
  longlong *plVar14;
  ulonglong uVar15;
  ushort uVar16;
  longlong lVar17;
  longlong lVar18;
  uint uVar19;
  ulonglong uVar20;
  int iVar21;
  undefined8 **ppuVar22;
  uint *puVar23;
  undefined8 *local_60;
  longlong *local_58;
  uint local_50;
  uint local_4c;
  uint local_48;
  byte local_41;
  
  uVar12 = *(uint *)(param_2 + 4);
  if (uVar12 < 3) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x10e9f)
    ;
    return 0xb;
  }
  lVar18 = *param_1;
  puVar4 = *(undefined8 **)(param_2 + 0x70);
  local_58 = param_1;
  if (*(char *)(lVar18 + 0x10) != '\0') {
    lVar5 = puVar4[5];
    if (((*(byte *)((longlong)puVar4 + 0x34) & 4) == 0) ||
       (*(uint *)(lVar5 + 0x20) < *(uint *)(puVar4 + 6))) {
      if (*(uint *)(lVar5 + 0x30) != 0) {
        return (ulonglong)*(uint *)(lVar5 + 0x30);
      }
      if (*(uint *)(lVar5 + 0xc0) < *(uint *)(lVar5 + 0xb8)) {
        uVar11 = FUN_14002c000((longlong)puVar4);
      }
      else {
        uVar11 = FUN_14002c390((longlong)puVar4,param_2,param_3,param_4);
      }
    }
    else {
      if (*(int *)(lVar5 + 0x80) == 0) goto LAB_14002e854;
      uVar11 = FUN_1400225b0((longlong)puVar4);
    }
    param_3 = param_3 & 0xffffffff;
    param_4 = (longlong *)((ulonglong)param_4 & 0xffffffff);
    if (uVar11 != 0) {
      return (ulonglong)uVar11;
    }
  }
LAB_14002e854:
  uVar16 = *(ushort *)((longlong)puVar4 + 0x34);
  if ((uVar16 & 2) != 0) {
    uVar11 = FUN_1400225b0((longlong)puVar4);
    if (uVar11 != 0) goto LAB_14002ef36;
    uVar16 = *(ushort *)((longlong)puVar4 + 0x34);
  }
  local_50 = (uint)param_4;
  local_41 = (byte)param_3;
  uVar11 = 0;
  if ((param_6 == 0) && ((uVar16 & 8) != 0)) {
    uVar11 = *(uint *)(puVar4 + 6);
  }
  *(ushort *)((longlong)puVar4 + 0x34) = uVar16 & 0xfff7;
  bVar7 = false;
  plVar13 = (longlong *)
            (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(lVar18 + 0x118) + 0x40),param_5,0);
  local_4c = uVar12;
  if (plVar13 == (longlong *)0x0) {
    plVar14 = (longlong *)0x0;
  }
  else {
    plVar14 = (longlong *)plVar13[1];
    if (*plVar14 == 0) {
      plVar14 = (longlong *)FUN_140026530(*(longlong *)(lVar18 + 0x118),param_5,plVar13);
      if (plVar14 == (longlong *)0x0) {
        bVar7 = false;
        plVar14 = (longlong *)0x0;
        goto LAB_14002eaaa;
      }
      sVar9 = *(short *)((longlong)plVar14 + 0x36);
    }
    else {
      piVar1 = (int *)(*(longlong *)(lVar18 + 0x118) + 0x18);
      *piVar1 = *piVar1 + 1;
      sVar9 = *(short *)((longlong)plVar14 + 0x36) + 1;
      *(short *)((longlong)plVar14 + 0x36) = sVar9;
    }
    if (1 < sVar9) {
      if ((*(ushort *)((longlong)plVar14 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(plVar14);
      }
      else {
        lVar18 = plVar14[5];
        *(int *)(lVar18 + 0x98) = *(int *)(lVar18 + 0x98) + -1;
        plVar14[4] = *(longlong *)(lVar18 + 0xa8);
        *(longlong **)(lVar18 + 0xa8) = plVar14;
        (**(code **)(**(longlong **)(lVar18 + 0x48) + 0x90))
                  (*(longlong **)(lVar18 + 0x48),
                   (ulonglong)((int)plVar14[6] - 1) * *(longlong *)(lVar18 + 0xc0),plVar14[1]);
      }
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0xe990
                   );
      return 0xb;
    }
    *(ushort *)((longlong)puVar4 + 0x34) =
         *(ushort *)((longlong)puVar4 + 0x34) | *(ushort *)((longlong)plVar14 + 0x34) & 8;
    plVar13 = (longlong *)plVar14[3];
    if (*(char *)(lVar18 + 0x10) == '\0') {
      if ((*(byte *)((longlong)plVar14 + 0x34) & 2) != 0) {
        lVar5 = plVar14[8];
        if ((longlong *)plVar13[2] == plVar14) {
          plVar13[2] = lVar5;
        }
        lVar17 = plVar14[7];
        if (lVar17 == 0) {
          plVar13[1] = lVar5;
          if (lVar5 != 0) goto LAB_14002ea8c;
          *plVar13 = 0;
          *(undefined1 *)((longlong)plVar13 + 0x2d) = 2;
        }
        else {
          *(longlong *)(lVar17 + 0x40) = lVar5;
          if (lVar5 == 0) {
            *plVar13 = lVar17;
          }
          else {
LAB_14002ea8c:
            *(longlong *)(lVar5 + 0x38) = lVar17;
          }
        }
      }
      *(int *)(plVar13 + 3) = (int)plVar13[3] + -1;
      (*DAT_14011cb10)(plVar13[8],*plVar14,1);
      bVar7 = true;
    }
    else {
      iVar21 = *(int *)(lVar18 + 0x20) + 1;
      (*DAT_14011cb18)(plVar13[8],*plVar14,(int)plVar14[6],iVar21);
      *(int *)(plVar14 + 6) = iVar21;
      bVar7 = true;
      if ((~*(uint *)((longlong)plVar14 + 0x34) & 10) == 0) {
        plVar13 = (longlong *)plVar14[3];
        lVar5 = plVar14[8];
        if ((longlong *)plVar13[2] == plVar14) {
          plVar13[2] = lVar5;
        }
        lVar17 = plVar14[7];
        if (lVar17 == 0) {
          plVar13[1] = lVar5;
          if (lVar5 != 0) goto LAB_14002ea5a;
          *(undefined1 *)((longlong)plVar13 + 0x2d) = 2;
          plVar14[7] = 0;
          plVar14[8] = 0;
LAB_14002eff4:
          plVar13[1] = (longlong)plVar14;
          if (*(char *)((longlong)plVar13 + 0x2c) != '\0') {
            *(undefined1 *)((longlong)plVar13 + 0x2d) = 1;
            *plVar13 = (longlong)plVar14;
            goto LAB_14002eaaa;
          }
        }
        else {
          *(longlong *)(lVar17 + 0x40) = lVar5;
          if (lVar5 == 0) {
            plVar14[8] = 0;
          }
          else {
LAB_14002ea5a:
            *(longlong *)(lVar5 + 0x38) = lVar17;
            lVar17 = *plVar13;
            plVar14[8] = 0;
            plVar14[7] = lVar17;
            if (lVar17 == 0) goto LAB_14002eff4;
          }
          *(longlong **)(lVar17 + 0x40) = plVar14;
        }
        *plVar13 = (longlong)plVar14;
      }
    }
  }
LAB_14002eaaa:
  iVar21 = *(int *)(puVar4 + 6);
  (*DAT_14011cb18)(*(undefined8 *)(puVar4[3] + 0x40),*puVar4);
  uVar19 = local_4c;
  *(uint *)(puVar4 + 6) = param_5;
  uVar12 = *(uint *)((longlong)puVar4 + 0x34);
  if ((~uVar12 & 10) == 0) {
    plVar13 = (longlong *)puVar4[3];
    lVar5 = puVar4[8];
    if ((undefined8 *)plVar13[2] == puVar4) {
      plVar13[2] = lVar5;
    }
    lVar17 = puVar4[7];
    if (lVar17 == 0) {
      plVar13[1] = lVar5;
      if (lVar5 != 0) goto LAB_14002eb15;
      *(undefined1 *)((longlong)plVar13 + 0x2d) = 2;
      puVar4[7] = 0;
      puVar4[8] = 0;
LAB_14002eb41:
      plVar13[1] = (longlong)puVar4;
      if (*(char *)((longlong)plVar13 + 0x2c) != '\0') {
        *(undefined1 *)((longlong)plVar13 + 0x2d) = 1;
      }
    }
    else {
      *(longlong *)(lVar17 + 0x40) = lVar5;
      if (lVar5 == 0) {
        puVar4[8] = 0;
      }
      else {
LAB_14002eb15:
        *(longlong *)(lVar5 + 0x38) = lVar17;
        lVar17 = *plVar13;
        puVar4[8] = 0;
        puVar4[7] = lVar17;
        if (lVar17 == 0) goto LAB_14002eb41;
      }
      *(undefined8 **)(lVar17 + 0x40) = puVar4;
    }
    *plVar13 = (longlong)puVar4;
  }
  if ((uVar12 & 0x11) != 0) {
    uVar16 = (ushort)uVar12 & 0xffef;
    *(ushort *)((longlong)puVar4 + 0x34) = uVar16;
    if ((uVar12 & 1) != 0) {
      *(ushort *)((longlong)puVar4 + 0x34) = uVar16 ^ 3;
      plVar13 = (longlong *)puVar4[3];
      puVar4[8] = 0;
      lVar5 = *plVar13;
      puVar4[7] = lVar5;
      if (lVar5 == 0) {
        plVar13[1] = (longlong)puVar4;
        if (*(char *)((longlong)plVar13 + 0x2c) != '\0') {
          *(undefined1 *)((longlong)plVar13 + 0x2d) = 1;
        }
      }
      else {
        *(undefined8 **)(lVar5 + 0x40) = puVar4;
      }
      *plVar13 = (longlong)puVar4;
      if (((uVar12 & 8) == 0) && (plVar13[2] == 0)) {
        plVar13[2] = (longlong)puVar4;
      }
    }
  }
  if (bVar7 && *(char *)(lVar18 + 0x10) != '\0') {
    (*DAT_14011cb18)(*(undefined8 *)(plVar14[3] + 0x40),*plVar14,(int)plVar14[6]);
    *(int *)(plVar14 + 6) = iVar21;
    uVar12 = *(uint *)((longlong)plVar14 + 0x34);
    if ((~uVar12 & 10) == 0) {
      plVar13 = (longlong *)plVar14[3];
      lVar5 = plVar14[8];
      if ((longlong *)plVar13[2] == plVar14) {
        plVar13[2] = lVar5;
      }
      lVar17 = plVar14[7];
      if (lVar17 == 0) {
        plVar13[1] = lVar5;
        if (lVar5 != 0) goto LAB_14002ec22;
        *(undefined1 *)((longlong)plVar13 + 0x2d) = 2;
        plVar14[7] = 0;
        plVar14[8] = 0;
LAB_14002ec4e:
        plVar13[1] = (longlong)plVar14;
        if (*(char *)((longlong)plVar13 + 0x2c) != '\0') {
          *(undefined1 *)((longlong)plVar13 + 0x2d) = 1;
        }
      }
      else {
        *(longlong *)(lVar17 + 0x40) = lVar5;
        if (lVar5 == 0) {
          plVar14[8] = 0;
        }
        else {
LAB_14002ec22:
          *(longlong *)(lVar5 + 0x38) = lVar17;
          lVar17 = *plVar13;
          plVar14[8] = 0;
          plVar14[7] = lVar17;
          if (lVar17 == 0) goto LAB_14002ec4e;
        }
        *(longlong **)(lVar17 + 0x40) = plVar14;
      }
      *plVar13 = (longlong)plVar14;
    }
    if ((uVar12 & 0x20) == 0) {
      FUN_1400208a0(plVar14);
    }
    else {
      lVar5 = plVar14[5];
      *(int *)(lVar5 + 0x98) = *(int *)(lVar5 + 0x98) + -1;
      plVar14[4] = *(longlong *)(lVar5 + 0xa8);
      *(longlong **)(lVar5 + 0xa8) = plVar14;
      (**(code **)(**(longlong **)(lVar5 + 0x48) + 0x90))
                (*(longlong **)(lVar5 + 0x48),(ulonglong)(iVar21 - 1) * *(longlong *)(lVar5 + 0xc0),
                 plVar14[1]);
    }
  }
  if (uVar11 != 0) {
    uVar12 = (**(code **)(lVar18 + 0x108))(lVar18,uVar11,&local_60);
    if (uVar12 != 0) {
      uVar15 = (ulonglong)uVar12;
      if (*(uint *)(lVar18 + 0x24) < uVar11) {
        return uVar15;
      }
      puVar23 = *(uint **)(lVar18 + 0x40);
      if (puVar23 == (uint *)0x0) {
        return uVar15;
      }
      puVar4 = *(undefined8 **)(lVar18 + 0x110);
      uVar11 = uVar11 - 1;
      do {
        uVar12 = puVar23[2];
        if (uVar12 == 0) {
          if (*puVar23 < 0xf81) {
            pbVar3 = (byte *)((longlong)puVar23 + (ulonglong)(uVar11 >> 3) + 0x10);
            *pbVar3 = *pbVar3 & ~(byte)(1 << ((byte)uVar11 & 7));
            return uVar15;
          }
          pauVar2 = (undefined1 (*) [16])(puVar23 + 4);
          FUN_1400d2d90(puVar4,(undefined8 *)pauVar2,0x1f0);
          FUN_1400d1de0(pauVar2,0,0x1f0);
          puVar23[1] = 0;
          uVar12 = 0;
          lVar18 = 0;
          do {
            iVar21 = *(int *)((longlong)puVar4 + lVar18 * 4);
            if ((iVar21 != 0) && (iVar21 != uVar11 + 1)) {
              uVar20 = (ulonglong)((iVar21 - 1U) % 0x7c);
              uVar12 = uVar12 + 1;
              puVar23[1] = uVar12;
              uVar19 = puVar23[uVar20 + 4];
              while (uVar19 != 0) {
                uVar19 = (int)uVar20 + 1;
                uVar20 = (ulonglong)uVar19;
                if (0x7b < uVar19) {
                  uVar20 = 0;
                }
                uVar19 = *(uint *)(*pauVar2 + uVar20 * 4);
              }
              *(undefined4 *)(*pauVar2 + uVar20 * 4) =
                   *(undefined4 *)((longlong)puVar4 + lVar18 * 4);
            }
            lVar18 = lVar18 + 1;
          } while (lVar18 != 0x7c);
          return uVar15;
        }
        uVar20 = (ulonglong)uVar11;
        uVar11 = uVar11 % uVar12;
        puVar23 = *(uint **)(puVar23 + (uVar20 / uVar12) * 2 + 4);
      } while (puVar23 != (uint *)0x0);
      return uVar15;
    }
    uVar16 = *(ushort *)((longlong)local_60 + 0x34);
    uVar10 = uVar16 | 8;
    *(ushort *)((longlong)local_60 + 0x34) = uVar10;
    if ((uVar16 & 0x11) != 0) {
      uVar10 = uVar16 & 0xffef | 8;
      *(ushort *)((longlong)local_60 + 0x34) = uVar10;
      if ((uVar16 & 1) != 0) {
        *(ushort *)((longlong)local_60 + 0x34) = uVar10 ^ 3;
        plVar13 = (longlong *)local_60[3];
        local_60[8] = 0;
        lVar18 = *plVar13;
        local_60[7] = lVar18;
        if (lVar18 == 0) {
          plVar13[1] = (longlong)local_60;
          if (*(char *)((longlong)plVar13 + 0x2c) != '\0') {
            *(undefined1 *)((longlong)plVar13 + 0x2d) = 1;
          }
        }
        else {
          *(undefined8 **)(lVar18 + 0x40) = local_60;
        }
        *plVar13 = (longlong)local_60;
        uVar10 = *(ushort *)((longlong)local_60 + 0x34);
      }
    }
    if ((uVar10 & 0x20) == 0) {
      FUN_1400208a0(local_60);
    }
    else {
      lVar18 = local_60[5];
      *(int *)(lVar18 + 0x98) = *(int *)(lVar18 + 0x98) + -1;
      local_60[4] = *(undefined8 *)(lVar18 + 0xa8);
      *(undefined8 **)(lVar18 + 0xa8) = local_60;
      (**(code **)(**(longlong **)(lVar18 + 0x48) + 0x90))
                (*(longlong **)(lVar18 + 0x48),
                 (ulonglong)(*(int *)(local_60 + 6) - 1) * *(longlong *)(lVar18 + 0xc0),local_60[1])
      ;
    }
  }
  bVar8 = local_41;
  uVar12 = local_50;
  local_48 = 0;
  *(uint *)(param_2 + 4) = param_5;
  if ((local_41 & 0xfb) == 1) {
    uVar15 = FUN_14002f130(param_2);
    uVar11 = (uint)uVar15;
    if (uVar11 != 0) goto LAB_14002ef36;
    uVar12 = local_50;
    if (bVar8 == 1) {
      return 0;
    }
  }
  else {
    uVar11 = **(uint **)(param_2 + 0x50);
    uVar11 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18;
    if (uVar11 != 0) {
      FUN_14002f2c0(local_58,uVar11,'\x04',param_5,&local_48);
      if (local_48 != 0) {
        return (ulonglong)local_48;
      }
    }
  }
  ppuVar22 = &local_60;
  uVar15 = (ulonglong)uVar12;
  plVar13 = (longlong *)0x0;
  uVar11 = (**(code **)(*local_58 + 0x108))();
  if (uVar11 == 0) {
    pcVar6 = (char *)local_60[2];
    if (uVar12 == *(uint *)(pcVar6 + 4)) {
      local_60 = *(undefined8 **)(pcVar6 + 0x70);
    }
    else {
      *(undefined8 *)(pcVar6 + 0x50) = local_60[1];
      *(undefined8 **)(pcVar6 + 0x70) = local_60;
      *(longlong **)(pcVar6 + 0x48) = local_58;
      *(uint *)(pcVar6 + 4) = uVar12;
      uVar15 = 100;
      if (uVar12 != 1) {
        uVar15 = 0;
      }
      pcVar6[9] = (char)uVar15;
    }
    uVar11 = FUN_14000bb90((longlong)local_60,uVar15,ppuVar22,plVar13);
    if (uVar11 != 0) {
      FUN_14002da50((longlong)pcVar6);
      return (ulonglong)uVar11;
    }
    uVar15 = FUN_14002f4c0(pcVar6,uVar19,param_5,bVar8);
    local_48 = (uint)uVar15;
    FUN_14002da50((longlong)pcVar6);
    if ((uint)uVar15 == 0) {
      FUN_14002f2c0(local_58,param_5,bVar8,uVar12,&local_48);
      return (ulonglong)local_48;
    }
    return uVar15 & 0xffffffff;
  }
LAB_14002ef36:
  return (ulonglong)uVar11;
}

