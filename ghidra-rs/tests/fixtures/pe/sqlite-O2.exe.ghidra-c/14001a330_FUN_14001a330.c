
uint FUN_14001a330(longlong *param_1,longlong param_2,byte *param_3,longlong param_4,
                  undefined8 *param_5,undefined8 *param_6,uint *param_7,uint *param_8,uint *param_9)

{
  byte bVar1;
  ushort uVar2;
  undefined8 *puVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  undefined8 uVar7;
  longlong lVar8;
  longlong lVar9;
  char *pcVar10;
  ulonglong uVar11;
  char *pcVar12;
  longlong *plVar13;
  undefined *puVar14;
  longlong lVar15;
  char *pcVar16;
  uint uVar17;
  longlong lVar18;
  uint uVar19;
  longlong *plVar20;
  bool bVar21;
  longlong *local_58;
  longlong *local_50;
  byte *local_48;
  
  local_58 = (longlong *)0x0;
  uVar4 = *(uint *)(param_1 + 5);
  lVar18 = param_1[4];
  if (0 < (int)uVar4) {
    if (uVar4 == 1) {
      uVar11 = 0;
    }
    else {
      plVar20 = (longlong *)(lVar18 + 0x28);
      uVar11 = 0;
      do {
        puVar3 = (undefined8 *)plVar20[-4];
        if (puVar3 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar3[1] + 8) = *puVar3;
        }
        puVar3 = (undefined8 *)*plVar20;
        if (puVar3 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar3[1] + 8) = *puVar3;
        }
        uVar11 = uVar11 + 2;
        plVar20 = plVar20 + 8;
      } while ((uVar4 & 0x7ffffffe) != uVar11);
      if ((uVar4 & 1) == 0) goto LAB_14001a3e3;
    }
    puVar3 = *(undefined8 **)(lVar18 + 8 + uVar11 * 0x20);
    if (puVar3 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar3[1] + 8) = *puVar3;
    }
  }
LAB_14001a3e3:
  uVar6 = *(uint *)((longlong)param_1 + 0x2c);
  lVar18 = *(longlong *)(lVar18 + 0x18);
  *(undefined1 *)(param_1 + 0xc) = *(undefined1 *)(lVar18 + 0x71);
  if ((*(byte *)(lVar18 + 0x72) & 1) == 0) {
    uVar19 = 0;
    uVar4 = FUN_140043ae0(param_1,0,(ulonglong *)&local_58,(longlong *)0x0);
    if (uVar4 == 0) {
      uVar4 = *(uint *)(param_1 + 5);
      goto LAB_14001a428;
    }
    bVar21 = true;
    pcVar16 = (char *)0x0;
    pcVar12 = (char *)0x0;
    uVar6 = 0;
    uVar17 = 0;
  }
  else {
LAB_14001a428:
    local_48 = param_3;
    if (1 < (int)uVar4) {
      lVar18 = (ulonglong)uVar4 * 0x20 + -8;
      uVar11 = (ulonglong)uVar4;
      do {
        if (((*(byte *)(*(longlong *)(param_1[4] + lVar18) + 0x72) & 1) == 0) &&
           (uVar4 = FUN_140043ae0(param_1,(ulonglong)((int)uVar11 - 1),(ulonglong *)&local_58,
                                  (longlong *)0x0), uVar4 != 0)) {
          bVar21 = true;
          goto LAB_14001a4f0;
        }
        lVar18 = lVar18 + -0x20;
        bVar21 = 2 < uVar11;
        uVar11 = uVar11 - 1;
      } while (bVar21);
    }
    if ((uVar6 & 1) == 0) {
      *(byte *)((longlong)param_1 + 0x2c) = *(byte *)((longlong)param_1 + 0x2c) & 0xfe;
    }
    lVar18 = FUN_14001a970((longlong)param_1,local_48,param_2);
    if (lVar18 == 0) {
      bVar21 = false;
      uVar4 = 0;
LAB_14001a4f0:
      pcVar16 = (char *)0x0;
      uVar17 = 0;
      pcVar12 = (char *)0x0;
      uVar19 = 0;
      uVar6 = 0;
    }
    else {
      if (*(char *)(lVar18 + 0x3f) == '\x02') {
        bVar21 = false;
        pcVar16 = (char *)0x0;
        pcVar12 = (char *)0x0;
        uVar19 = 0;
        uVar6 = 0;
        uVar17 = 0;
      }
      else {
        uVar6 = 1;
        pcVar16 = "INTEGER";
        if (param_4 == 0) {
          pcVar10 = (char *)0x0;
          bVar21 = false;
          uVar17 = 0;
        }
        else {
          uVar4 = (uint)*(short *)(lVar18 + 0x36);
          if (0 < (int)uVar4) {
            local_50 = (longlong *)(ulonglong)uVar4;
            plVar20 = (longlong *)0x0;
LAB_14001a52d:
            plVar13 = (longlong *)(*(longlong *)(lVar18 + 8) + (longlong)plVar20 * 0x18);
            lVar15 = 0;
            do {
              bVar1 = *(byte *)(*(longlong *)(*(longlong *)(lVar18 + 8) + (longlong)plVar20 * 0x18)
                               + lVar15);
              if (bVar1 == *(byte *)(param_4 + lVar15)) {
                if ((ulonglong)bVar1 == 0) goto LAB_14001a58f;
              }
              else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_4 + lVar15)])
              goto LAB_14001a566;
              lVar15 = lVar15 + 1;
            } while( true );
          }
          plVar20 = (longlong *)0x0;
          plVar13 = (longlong *)0x0;
LAB_14001a58f:
          uVar19 = (uint)plVar20;
          if (uVar19 == uVar4) {
LAB_14001a594:
            uVar6 = 1;
            if (((*(byte *)(lVar18 + 0x30) & 0x80) != 0) ||
               (uVar7 = FUN_14001b360(param_4), (int)uVar7 == 0)) {
              bVar21 = false;
              pcVar16 = (char *)0x0;
              pcVar12 = (char *)0x0;
              uVar19 = 0;
              uVar6 = 0;
              uVar17 = 0;
              goto LAB_14001a6d2;
            }
            uVar19 = (uint)*(short *)(lVar18 + 0x34);
            if ((int)uVar19 < 0) {
              pcVar10 = (char *)0x0;
              bVar21 = false;
              uVar17 = 0;
              goto LAB_14001a6bb;
            }
            plVar13 = (longlong *)((longlong)(int)uVar19 * 0x18 + *(longlong *)(lVar18 + 8));
          }
          uVar6 = 1;
          if (plVar13 == (longlong *)0x0) {
            pcVar10 = (char *)0x0;
            bVar21 = false;
            uVar17 = 0;
          }
          else {
            uVar2 = *(ushort *)((longlong)plVar13 + 0x12);
            local_50 = plVar13;
            if ((uVar2 & 4) == 0) {
              uVar4 = *(uint *)(plVar13 + 1) >> 4 & 0xf;
              if (uVar4 == 0) {
                pcVar16 = (char *)0x0;
              }
              else {
                pcVar16 = *(char **)(&DAT_14011cc28 + (ulonglong)uVar4 * 8);
              }
            }
            else {
              lVar15 = *plVar13;
              lVar8 = FUN_1400d1d60(lVar15);
              pcVar16 = (char *)(lVar15 + lVar8 + 1);
            }
            uVar17 = 0;
            if ((uVar2 & 0x200) == 0) {
              pcVar10 = (char *)0x0;
            }
            else {
              lVar15 = *local_50;
              lVar8 = FUN_1400d1d60(lVar15);
              lVar9 = lVar15 + lVar8;
              if ((uVar2 & 4) != 0) {
                lVar9 = FUN_1400d1d60(lVar9 + 1);
                lVar9 = lVar15 + lVar9 + lVar8 + 1;
              }
              pcVar10 = (char *)(lVar9 + 1);
            }
            bVar21 = (*(byte *)(local_50 + 1) & 0xf) != 0;
            uVar6 = uVar2 & 1;
            if (uVar19 == (int)*(short *)(lVar18 + 0x34)) {
              uVar17 = *(uint *)(lVar18 + 0x30) >> 3 & 1;
            }
          }
        }
LAB_14001a6bb:
        uVar19 = (uint)bVar21;
        pcVar12 = "BINARY";
        if (pcVar10 != (char *)0x0) {
          pcVar12 = pcVar10;
        }
        bVar21 = true;
      }
LAB_14001a6d2:
      uVar4 = 0;
    }
  }
  plVar20 = local_58;
  if (param_5 != (undefined8 *)0x0) {
    *param_5 = pcVar16;
  }
  if (param_6 != (undefined8 *)0x0) {
    *param_6 = pcVar12;
  }
  if (param_7 != (uint *)0x0) {
    *param_7 = uVar19;
  }
  if (param_8 != (uint *)0x0) {
    *param_8 = uVar6;
  }
  if (param_9 != (uint *)0x0) {
    *param_9 = uVar17;
  }
  if (!bVar21) {
    if (local_58 != (longlong *)0x0) {
      if (param_1 == (longlong *)0x0) {
LAB_14001a767:
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(local_58);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(plVar20);
      }
      else if (param_1[0x60] == 0) {
        if ((longlong *)param_1[0x3e] <= local_58) goto LAB_14001a767;
        if (local_58 < (longlong *)param_1[0x3c]) {
          if (local_58 < (longlong *)param_1[0x3d]) goto LAB_14001a767;
          *local_58 = param_1[0x39];
          param_1[0x39] = (longlong)local_58;
        }
        else {
          *local_58 = param_1[0x3b];
          param_1[0x3b] = (longlong)local_58;
        }
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)local_58);
      }
    }
    local_58 = (longlong *)FUN_140011980();
    uVar4 = 1;
  }
  puVar14 = &DAT_1400fd3c2;
  if (local_58 == (longlong *)0x0) {
    puVar14 = (undefined *)0x0;
  }
  FUN_14000a390(param_1,uVar4,(longlong)puVar14);
  plVar20 = local_58;
  if (local_58 == (longlong *)0x0) goto LAB_14001a841;
  if (param_1 != (longlong *)0x0) {
    if (param_1[0x60] != 0) {
      FUN_14001cf80((longlong)param_1,(ulonglong)local_58);
      goto LAB_14001a841;
    }
    if (local_58 < (longlong *)param_1[0x3e]) {
      if ((longlong *)param_1[0x3c] <= local_58) {
        *local_58 = param_1[0x3b];
        param_1[0x3b] = (longlong)local_58;
        goto LAB_14001a841;
      }
      if ((longlong *)param_1[0x3d] <= local_58) {
        *local_58 = param_1[0x39];
        param_1[0x39] = (longlong)local_58;
        goto LAB_14001a841;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(local_58);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar20);
LAB_14001a841:
  if ((uVar4 != 0) || (uVar6 = 0, *(char *)((longlong)param_1 + 99) != '\0')) {
    uVar6 = FUN_1400303b0(param_1,uVar4);
  }
  return uVar6;
LAB_14001a566:
  plVar20 = (longlong *)((longlong)plVar20 + 1);
  if (plVar20 == local_50) goto LAB_14001a594;
  goto LAB_14001a52d;
}

