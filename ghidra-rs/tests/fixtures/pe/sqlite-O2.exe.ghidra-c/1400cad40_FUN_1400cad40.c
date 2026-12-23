
/* WARNING: Removing unreachable block (ram,0x0001400cb108) */

ulonglong FUN_1400cad40(ulonglong *param_1)

{
  longlong lVar1;
  bool bVar2;
  uint uVar3;
  int iVar4;
  undefined8 *puVar5;
  int *piVar6;
  longlong *plVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  longlong lVar10;
  longlong lVar11;
  ulonglong uVar12;
  longlong *plVar13;
  ulonglong uVar14;
  ulonglong *local_c0;
  code *local_b8;
  code *local_b0;
  undefined8 local_a8;
  ulonglong **local_98;
  ulonglong local_90;
  ulonglong *local_88;
  int *local_80;
  undefined8 *puStack_78;
  undefined8 local_70;
  undefined8 uStack_68;
  ulonglong local_60;
  undefined8 uStack_58;
  longlong local_50;
  int *local_48;
  
  uVar12 = *param_1;
  uVar8 = param_1[0x29];
  local_60 = 0;
  uStack_58 = 0;
  local_70 = 0;
  uStack_68 = 0;
  local_80 = (int *)0x0;
  puStack_78 = (undefined8 *)0x0;
  if (*(longlong *)(uVar8 + 0x30) == 0) {
    lVar10 = -0x8000;
  }
  else {
    lVar10 = -0x100000000;
    plVar13 = (longlong *)(*(longlong *)(uVar12 + 0x20) + 0x18);
    do {
      lVar10 = lVar10 + 0x100000000;
      lVar11 = *plVar13;
      plVar13 = plVar13 + 4;
    } while (lVar11 != *(longlong *)(uVar8 + 0x30));
    lVar10 = lVar10 >> 0x20;
  }
  local_88 = param_1;
  puVar5 = (undefined8 *)
           FUN_14001a970(uVar12,*(byte **)(uVar8 + 8),
                         *(longlong *)(*(longlong *)(uVar12 + 0x20) + lVar10 * 0x20));
  param_1[0x15] = (ulonglong)puVar5;
  *(undefined1 *)((longlong)param_1 + 0xc4) = *(undefined1 *)(uVar8 + 0x10);
  if (puVar5 != (undefined8 *)0x0) {
    uVar3 = FUN_140088650(param_1,puVar5);
    if (uVar3 != 0) {
      return (ulonglong)uVar3;
    }
  }
  lVar10 = *(longlong *)(uVar8 + 0x18);
  if (lVar10 == 0) {
    uVar14 = 0;
  }
  else {
    local_60 = local_60 & 0xffffffff00000000;
    local_b8 = FUN_140082ec0;
    local_b0 = FUN_1400853e0;
    local_a8 = 0;
    local_98 = &local_88;
    iVar4 = *(int *)((longlong)param_1 + 0x114) + *(int *)(lVar10 + 0x28);
    *(int *)((longlong)param_1 + 0x114) = iVar4;
    local_c0 = param_1;
    if (*(int *)(*param_1 + 0x94) < iVar4) {
      FUN_1400117e0((longlong *)param_1);
      uVar14 = 1;
    }
    else {
      FUN_14007c080((longlong)&local_c0,lVar10);
      *(int *)((longlong)local_c0 + 0x114) =
           *(int *)((longlong)local_c0 + 0x114) - *(int *)(lVar10 + 0x28);
      *(uint *)(lVar10 + 4) = *(uint *)(lVar10 + 4) | (uint)local_60 & 0x8010;
      uVar14 = 1;
      if (uStack_68._4_4_ < 1) {
        uVar14 = (ulonglong)(0 < (int)local_c0[6]);
      }
    }
  }
  lVar10 = *(longlong *)(uVar8 + 0x38);
  if (lVar10 != 0 && (int)uVar14 == 0) {
    local_90 = uVar12;
    do {
      if (((*(longlong *)(lVar10 + 0x10) != 0) &&
          (FUN_140086490((longlong *)param_1,*(longlong *)(lVar10 + 0x10),&local_88),
          (int)param_1[6] != 0)) && ((uint)param_1[3] != 0)) {
        return (ulonglong)(uint)param_1[3];
      }
      if (*(longlong *)(lVar10 + 0x18) == 0) {
        uVar14 = 0;
      }
      else {
        piVar6 = FUN_1400b40d0((longlong *)param_1,lVar10);
        if (piVar6 == (int *)0x0) {
          return 7;
        }
        local_48 = piVar6;
        if (*piVar6 < 1) {
LAB_1400cb05a:
          uVar8 = local_60;
          uVar14 = 7;
          if (*(char *)(uVar12 + 99) == '\0') {
            lVar11 = *(longlong *)(lVar10 + 0x28);
            local_80 = local_48;
            if (lVar11 == 0) {
LAB_1400cb1a1:
              uVar8 = FUN_140082d90(&local_88,*(int **)(lVar10 + 0x30));
              uVar14 = uVar8 & 0xffffffff;
              puVar5 = *(undefined8 **)(lVar10 + 0x40);
              if (!((int)uVar8 != 0 || puVar5 == (undefined8 *)0x0)) {
                puVar5[8] = local_48;
                local_60 = CONCAT44(local_60._4_4_,0x200);
                puStack_78 = puVar5;
                uVar9 = FUN_140082d90(&local_88,(int *)*puVar5);
                uVar3 = (uint)uVar9;
                if (uVar3 == 0) {
                  uVar9 = FUN_140082d90(&local_88,(int *)puVar5[2]);
                  uVar3 = (uint)uVar9;
                  if (uVar3 != 0) goto LAB_1400cb1ff;
                  bVar2 = FUN_140082ca0(&local_88,puVar5[3]);
                  uVar14 = 1;
                  if ((int)CONCAT71(extraout_var,bVar2) == 0) {
                    bVar2 = FUN_140082ca0(&local_88,puVar5[1]);
                    uVar3 = (uint)CONCAT71(extraout_var_00,bVar2);
                    goto LAB_1400cb1ff;
                  }
                }
                else {
LAB_1400cb1ff:
                  uVar14 = (ulonglong)uVar3;
                }
                local_60 = local_60 & 0xffffffff00000000;
              }
            }
            else {
              uVar3 = (uint)local_60;
              local_60 = local_60 & 0xfffffffff7ff6fef;
              local_c0 = local_88;
              local_b8 = FUN_140082ec0;
              local_b0 = (code *)0x0;
              if ((uVar8 & 0x80000) == 0) {
                local_b0 = FUN_1400853e0;
              }
              local_a8 = 0;
              iVar4 = *(int *)((longlong)local_88 + 0x114) + *(int *)(lVar11 + 0x28);
              *(int *)((longlong)local_88 + 0x114) = iVar4;
              local_98 = &local_88;
              if (*(int *)(*local_88 + 0x94) < iVar4) {
                FUN_1400117e0((longlong *)local_88);
                uVar14 = 1;
              }
              else {
                FUN_14007c080((longlong)&local_c0,lVar11);
                *(int *)((longlong)local_c0 + 0x114) =
                     *(int *)((longlong)local_c0 + 0x114) - *(int *)(lVar11 + 0x28);
                *(uint *)(lVar11 + 4) = *(uint *)(lVar11 + 4) | (uint)local_60 & 0x8010;
                local_60 = CONCAT44(local_60._4_4_,uVar3 & 0x8009010 | (uint)local_60);
                if (uStack_68._4_4_ < 1) {
                  uVar14 = 1;
                  if ((int)local_c0[6] < 1) goto LAB_1400cb1a1;
                }
                else {
                  uVar14 = 1;
                }
              }
            }
          }
        }
        else {
          lVar11 = 0;
          local_50 = lVar10;
          do {
            plVar13 = (longlong *)(piVar6 + lVar11 * 0x1c + 2);
            iVar4 = *(int *)((longlong)param_1 + 0x34);
            *(int *)((longlong)param_1 + 0x34) = iVar4 + 1;
            piVar6[lVar11 * 0x1c + 0x13] = iVar4;
            if (*(longlong *)(piVar6 + lVar11 * 0x1c + 0xc) == 0) {
              if (*plVar13 == 0) {
                plVar7 = plVar13 + 1;
              }
              else {
                plVar7 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
                lVar10 = -0x100000000;
                do {
                  lVar10 = lVar10 + 0x100000000;
                  lVar1 = *plVar7;
                  plVar7 = plVar7 + 4;
                } while (lVar1 != *plVar13);
                plVar7 = (longlong *)(*(longlong *)(*param_1 + 0x20) + (lVar10 >> 0x1b));
              }
              puVar5 = (undefined8 *)FUN_140011020((longlong *)param_1,0,(byte *)plVar13[2],*plVar7)
              ;
              plVar13[4] = (longlong)puVar5;
              if (puVar5 == (undefined8 *)0x0) {
                uVar14 = 1;
                uVar12 = local_90;
                lVar10 = local_50;
                goto LAB_1400cb123;
              }
              *(int *)((longlong)puVar5 + 0x2c) = *(int *)((longlong)puVar5 + 0x2c) + 1;
              uVar3 = FUN_140088650(param_1,puVar5);
              uVar14 = (ulonglong)uVar3;
            }
            else {
              uVar14 = 0;
              FUN_140086490((longlong *)param_1,*(longlong *)(piVar6 + lVar11 * 0x1c + 0xc),0);
              FUN_1400884b0((longlong *)param_1,(longlong)plVar13);
              FUN_140086490((longlong *)param_1,
                            *(longlong *)(*(longlong *)(local_50 + 0x20) + -0x40 + lVar11 * 0x70),0)
              ;
            }
          } while (((int)uVar14 == 0) && (lVar11 = lVar11 + 1, lVar11 < *local_48));
          uVar12 = local_90;
          lVar10 = local_50;
          if ((int)uVar14 == 0) goto LAB_1400cb05a;
        }
LAB_1400cb123:
        local_80 = (int *)0x0;
        FUN_1400504b0(uVar12,local_48);
        if ((int)uVar14 != 0) {
          return uVar14;
        }
      }
      lVar10 = *(longlong *)(lVar10 + 0x50);
    } while (lVar10 != 0);
  }
  return uVar14;
}

