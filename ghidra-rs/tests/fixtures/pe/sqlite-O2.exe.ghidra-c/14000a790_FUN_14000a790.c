
uint FUN_14000a790(longlong *param_1,int param_2,undefined8 param_3,longlong *param_4)

{
  char cVar1;
  uint uVar2;
  uint *puVar3;
  longlong lVar4;
  longlong *plVar5;
  longlong *plVar6;
  longlong lVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  longlong lVar11;
  undefined8 uVar12;
  uint uVar13;
  longlong lVar14;
  undefined8 **ppuVar15;
  undefined8 **ppuVar16;
  longlong *plVar17;
  ulonglong uVar18;
  int iVar19;
  uint uVar20;
  longlong *plVar21;
  bool bVar22;
  undefined8 *local_50;
  char local_41;
  
  puVar3 = (uint *)param_1[5];
  plVar17 = *(longlong **)(puVar3 + 2);
  plVar17[1] = *(longlong *)puVar3;
  uVar9 = *(uint *)(param_1 + 6);
  if (6 < uVar9) {
    return uVar9;
  }
  if ((0x61U >> (uVar9 & 0x1f) & 1) == 0) {
    return uVar9;
  }
  lVar4 = *plVar17;
  plVar5 = (longlong *)**(undefined8 **)(param_1[1] + 8);
  if ((*param_1 == 0) || (*(char *)((longlong)plVar17 + 0x24) != '\x02')) {
    uVar18 = 0;
    local_41 = (char)puVar3[4] != '\0';
    if (!(bool)local_41) {
      uVar18 = FUN_14000ae00(puVar3,0,(uint *)0x0,param_4);
      uVar18 = uVar18 & 0xffffffff;
    }
    iVar19 = *(int *)((longlong)param_1 + 0x14);
    if (iVar19 == 0 && (int)uVar18 == 0) {
      param_4 = (longlong *)0x0;
      uVar12 = FUN_14001b730((longlong *)param_1[1],*(uint *)(*(longlong *)(param_1[5] + 8) + 0x34),
                             0,0);
      uVar18 = 7;
      if ((int)uVar12 != 7) {
        iVar19 = *(int *)((longlong)param_1 + 0x14);
        goto LAB_14000a853;
      }
    }
    else if ((int)uVar18 == 0) {
LAB_14000a853:
      uVar18 = 0;
      if (iVar19 == 0) {
        uVar10 = FUN_14000ae00((uint *)param_1[1],2,(uint *)(param_1 + 2),param_4);
        if ((int)uVar10 == 0) {
          *(undefined4 *)((longlong)param_1 + 0x14) = 1;
        }
        else {
          uVar18 = uVar10 & 0xffffffff;
        }
      }
    }
  }
  else {
    uVar18 = 5;
    local_41 = '\x01';
  }
  uVar9 = *(uint *)(*(longlong *)(param_1[5] + 8) + 0x34);
  ppuVar15 = (undefined8 **)(longlong)(int)uVar9;
  uVar2 = *(uint *)((longlong)*(longlong **)(param_1[1] + 8) + 0x34);
  plVar17 = (longlong *)(ulonglong)uVar2;
  cVar1 = *(char *)(**(longlong **)(param_1[1] + 8) + 9);
  uVar10 = (ulonglong)(uVar9 != uVar2) << 3;
  if (cVar1 != '\x05') {
    uVar10 = uVar18;
  }
  if ((int)uVar18 != 0) {
    uVar10 = uVar18;
  }
  uVar8 = (uint)uVar10;
  uVar20 = *(uint *)(*(longlong *)(param_1[5] + 8) + 0x40);
  ppuVar16 = ppuVar15;
  if (param_2 != 0) {
    uVar13 = *(uint *)(param_1 + 3);
    iVar19 = 1;
    do {
      uVar8 = (uint)uVar10;
      if ((uVar20 < uVar13) || (uVar8 != 0)) break;
      uVar10 = 0;
      if (uVar13 != DAT_14011ca20 / *(uint *)(*(longlong *)(param_1[5] + 8) + 0x34) + 1) {
        plVar17 = (longlong *)0x2;
        ppuVar16 = &local_50;
        uVar10 = (**(code **)(lVar4 + 0x108))(lVar4,uVar13);
        if ((int)uVar10 == 0) {
          ppuVar16 = (undefined8 **)local_50[1];
          plVar17 = (longlong *)0x0;
          uVar8 = FUN_14000b650((longlong)param_1,(ulonglong)uVar13,(longlong)ppuVar16,0);
          uVar10 = (ulonglong)uVar8;
          if (local_50 != (undefined8 *)0x0) {
            uVar10 = (ulonglong)uVar8;
            if ((*(byte *)((longlong)local_50 + 0x34) & 0x20) == 0) {
              FUN_1400208a0(local_50);
            }
            else {
              lVar11 = local_50[5];
              *(int *)(lVar11 + 0x98) = *(int *)(lVar11 + 0x98) + -1;
              local_50[4] = *(undefined8 *)(lVar11 + 0xa8);
              *(undefined8 **)(lVar11 + 0xa8) = local_50;
              ppuVar16 = (undefined8 **)local_50[1];
              plVar17 = (longlong *)**(ulonglong **)(lVar11 + 0x48);
              (*(code *)plVar17[0x12])
                        (*(ulonglong **)(lVar11 + 0x48),
                         (ulonglong)(*(int *)(local_50 + 6) - 1) * *(longlong *)(lVar11 + 0xc0));
            }
          }
        }
        uVar13 = *(uint *)(param_1 + 3);
      }
      uVar8 = (uint)uVar10;
      uVar13 = uVar13 + 1;
      *(uint *)(param_1 + 3) = uVar13;
      bVar22 = iVar19 < param_2;
      iVar19 = iVar19 + 1;
    } while (bVar22 || param_2 < 0);
  }
  if (uVar8 != 0x65) {
    if (uVar8 != 0) goto LAB_14000ada4;
    *(uint *)(param_1 + 7) = uVar20;
    *(uint *)((longlong)param_1 + 0x34) = (uVar20 - *(uint *)(param_1 + 3)) + 1;
    if (*(uint *)(param_1 + 3) <= uVar20) {
      uVar8 = 0;
      if (*(int *)((longlong)param_1 + 0x3c) == 0) {
        lVar4 = **(longlong **)(param_1[5] + 8);
        param_1[8] = *(longlong *)(lVar4 + 0x70);
        *(longlong **)(lVar4 + 0x70) = param_1;
        *(undefined4 *)((longlong)param_1 + 0x3c) = 1;
      }
      goto LAB_14000ada4;
    }
  }
  if (uVar20 == 0) {
    uVar12 = *(undefined8 *)param_1[1];
    lVar11 = ((undefined8 *)param_1[1])[1];
    *(undefined8 *)(lVar11 + 8) = uVar12;
    *(undefined4 *)(lVar11 + 0x40) = 0;
    uVar8 = FUN_14002ada0(lVar11,uVar12,ppuVar16,plVar17);
    uVar20 = 1;
    if ((uVar8 != 0x65) && (uVar8 != 0)) goto LAB_14000ada4;
  }
  ppuVar16 = (undefined8 **)(ulonglong)((int)param_1[2] + 1);
  uVar8 = FUN_14000b8c0((undefined8 *)param_1[1],1,ppuVar16,plVar17);
  if (uVar8 != 0) goto LAB_14000ada4;
  if (*param_1 != 0) {
    FUN_14000b960(*param_1);
  }
  if (cVar1 == '\x05') {
    uVar18 = FUN_14000bab0((uint *)param_1[1],2,ppuVar16,plVar17);
    uVar8 = (uint)uVar18;
    if ((uint)uVar18 != 0) goto LAB_14000ada4;
  }
  if ((int)uVar9 < (int)uVar2) {
    iVar19 = (int)(uVar20 + (int)uVar2 / (int)uVar9 + -1) / ((int)uVar2 / (int)uVar9);
    uVar13 = iVar19 - (uint)(iVar19 ==
                            DAT_14011ca20 / *(uint *)(*(longlong *)(param_1[1] + 8) + 0x34) + 1);
    lVar11 = (longlong)(int)uVar20 * (longlong)ppuVar15;
    plVar6 = (longlong *)plVar5[9];
    uVar20 = *(uint *)(plVar5 + 4);
    if (uVar20 < uVar13) {
LAB_14000aba5:
      ppuVar16 = (undefined8 **)0x1;
      uVar18 = FUN_14000bbe0(plVar5,(char *)0x0,(longlong *)0x1,plVar17);
      uVar8 = (uint)uVar18;
    }
    else {
      do {
        uVar8 = 0;
        if (uVar13 != DAT_14011ca20 / *(uint *)(*(longlong *)(param_1[1] + 8) + 0x34) + 1) {
          ppuVar16 = &local_50;
          plVar17 = (longlong *)0x0;
          uVar8 = (*(code *)plVar5[0x21])(plVar5);
          if (uVar8 == 0) {
            lVar14 = local_50[5];
            if (((*(byte *)((longlong)local_50 + 0x34) & 4) == 0) ||
               (*(uint *)(lVar14 + 0x20) < *(uint *)(local_50 + 6))) {
              uVar8 = *(uint *)(lVar14 + 0x30);
              if (uVar8 == 0) {
                if (*(uint *)(lVar14 + 0xc0) < *(uint *)(lVar14 + 0xb8)) {
                  uVar8 = FUN_14002c000((longlong)local_50);
                }
                else {
                  uVar8 = FUN_14002c390((longlong)local_50,lVar14,ppuVar16,plVar17);
                }
              }
            }
            else if (*(int *)(lVar14 + 0x80) == 0) {
              uVar8 = 0;
            }
            else {
              uVar8 = FUN_1400225b0((longlong)local_50);
            }
            if (local_50 != (undefined8 *)0x0) {
              if ((*(byte *)((longlong)local_50 + 0x34) & 0x20) == 0) {
                FUN_1400208a0(local_50);
              }
              else {
                lVar14 = local_50[5];
                *(int *)(lVar14 + 0x98) = *(int *)(lVar14 + 0x98) + -1;
                local_50[4] = *(undefined8 *)(lVar14 + 0xa8);
                *(undefined8 **)(lVar14 + 0xa8) = local_50;
                ppuVar16 = (undefined8 **)local_50[1];
                plVar17 = (longlong *)**(longlong **)(lVar14 + 0x48);
                (*(code *)plVar17[0x12])(*(longlong **)(lVar14 + 0x48));
              }
            }
          }
        }
      } while ((uVar8 == 0) && (uVar13 = uVar13 + 1, uVar13 <= uVar20));
      if (uVar8 == 0) goto LAB_14000aba5;
    }
    lVar14 = (longlong)(int)(uVar2 + DAT_14011ca20);
    if (lVar11 < (int)(uVar2 + DAT_14011ca20)) {
      lVar14 = lVar11;
    }
    bVar22 = uVar8 == 0;
    if ((bVar22) &&
       (plVar21 = (longlong *)(longlong)(int)(DAT_14011ca20 + uVar9), (longlong)plVar21 < lVar14)) {
      do {
        local_50 = (undefined8 *)0x0;
        plVar17 = (longlong *)0x0;
        ppuVar16 = &local_50;
        uVar8 = (**(code **)(lVar4 + 0x108))(lVar4);
        if (uVar8 == 0) {
          ppuVar16 = (undefined8 **)(ulonglong)uVar9;
          plVar17 = plVar21;
          uVar8 = (**(code **)(*plVar6 + 0x18))(plVar6);
        }
        if (local_50 != (undefined8 *)0x0) {
          if ((*(byte *)((longlong)local_50 + 0x34) & 0x20) == 0) {
            FUN_1400208a0(local_50);
          }
          else {
            lVar7 = local_50[5];
            *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
            local_50[4] = *(undefined8 *)(lVar7 + 0xa8);
            *(undefined8 **)(lVar7 + 0xa8) = local_50;
            ppuVar16 = (undefined8 **)local_50[1];
            plVar17 = (longlong *)**(longlong **)(lVar7 + 0x48);
            (*(code *)plVar17[0x12])(*(longlong **)(lVar7 + 0x48));
          }
        }
        bVar22 = uVar8 == 0;
      } while ((bVar22) &&
              (plVar21 = (longlong *)((longlong)plVar21 + (longlong)ppuVar15),
              (longlong)plVar21 < lVar14));
    }
    if (!bVar22) goto LAB_14000ada4;
    uVar8 = (**(code **)(*plVar6 + 0x30))(plVar6);
    if (uVar8 != 0) goto LAB_14000ada4;
    if (lVar11 < (longlong)local_50) {
      uVar8 = (**(code **)(*plVar6 + 0x20))(plVar6);
      if (uVar8 != 0) goto LAB_14000ada4;
    }
    uVar12 = FUN_14000bf00((longlong)plVar5,0);
    uVar8 = (uint)uVar12;
  }
  else {
    *(uint *)(plVar5 + 4) = ((int)uVar9 / (int)uVar2) * uVar20;
    ppuVar16 = (undefined8 **)0x0;
    uVar18 = FUN_14000bbe0(plVar5,(char *)0x0,(longlong *)0x0,plVar17);
    uVar8 = (uint)uVar18;
  }
  if (uVar8 == 0) {
    uVar9 = FUN_14000bf60((longlong *)param_1[1],0);
    uVar8 = 0x65;
    if (uVar9 != 0) {
      uVar8 = uVar9;
    }
  }
LAB_14000ada4:
  if (local_41 == '\0') {
    FUN_14000c080((longlong *)param_1[5],(char *)0x0,ppuVar16,plVar17);
    FUN_14000bf60((longlong *)param_1[5],0);
  }
  uVar9 = 7;
  if (uVar8 != 0xc0a) {
    uVar9 = uVar8;
  }
  *(uint *)(param_1 + 6) = uVar9;
  return uVar9;
}

