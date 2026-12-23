
int FUN_1400853e0(undefined8 *param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  undefined4 uVar5;
  bool bVar6;
  uint uVar7;
  int iVar8;
  undefined7 extraout_var;
  undefined8 uVar9;
  undefined7 extraout_var_00;
  int *piVar10;
  longlong lVar11;
  int iVar12;
  longlong **pplVar13;
  longlong lVar14;
  longlong *plVar15;
  longlong lVar16;
  int *piVar17;
  longlong *local_d8;
  code *local_d0;
  code *local_c8;
  undefined8 local_c0;
  longlong **local_b0;
  longlong *local_a8;
  int *local_a0;
  undefined8 uStack_98;
  longlong **local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  longlong local_78;
  longlong **local_70;
  longlong local_68;
  longlong local_60;
  
  iVar12 = 1;
  if ((*(uint *)(param_2 + 4) & 4) == 0) {
    plVar1 = (longlong *)*param_1;
    local_70 = (longlong **)param_1[5];
    local_60 = *plVar1;
    if ((*(uint *)(param_2 + 4) & 0x40) == 0) {
      FUN_140086490(plVar1,param_2,local_70);
      iVar12 = 2;
      if ((int)plVar1[6] == 0) {
        iVar12 = 2 - (uint)(*(char *)(local_60 + 99) == '\0');
      }
    }
    else {
      local_68 = *(longlong *)(param_2 + 0x50);
      iVar12 = 0;
      lVar11 = param_2;
      do {
        *(byte *)(lVar11 + 4) = *(byte *)(lVar11 + 4) | 4;
        local_90 = (longlong **)0x0;
        uStack_88 = 0;
        local_a0 = (int *)0x0;
        uStack_98 = 0;
        local_80 = 0;
        local_a8 = plVar1;
        local_78 = lVar11;
        bVar6 = FUN_140082ca0(&local_a8,*(longlong *)(lVar11 + 0x60));
        if ((int)CONCAT71(extraout_var,bVar6) != 0) {
          return 2;
        }
        piVar17 = *(int **)(lVar11 + 0x28);
        if ((*(byte *)(lVar11 + 6) & 1) != 0) {
          *(undefined8 *)(*(longlong *)(piVar17 + 0xc) + 0x48) = *(undefined8 *)(lVar11 + 0x48);
          *(undefined8 *)(lVar11 + 0x48) = 0;
        }
        pplVar13 = local_70;
        if (0 < *piVar17) {
          lVar14 = 0x48;
          lVar16 = 0;
          do {
            lVar2 = *(longlong *)((longlong)piVar17 + lVar14 + -0x18);
            if ((lVar2 != 0) && ((*(byte *)(lVar2 + 4) & 4) == 0)) {
              if (pplVar13 == (longlong **)0x0) {
                iVar8 = 0;
              }
              else {
                iVar8 = *(int *)(pplVar13 + 4);
              }
              lVar3 = plVar1[0x2a];
              lVar4 = *(longlong *)((longlong)piVar17 + lVar14 + -0x30);
              if (lVar4 != 0) {
                plVar1[0x2a] = lVar4;
              }
              local_d0 = FUN_140082ec0;
              local_c8 = FUN_1400853e0;
              local_c0 = 0;
              local_d8 = plVar1;
              local_b0 = pplVar13;
              FUN_14007c190((longlong *)&local_d8,lVar2);
              plVar1[0x2a] = lVar3;
              if ((int)plVar1[6] != 0) {
                return 2;
              }
              if (*(char *)(local_60 + 99) != '\0') {
                return 2;
              }
              pplVar13 = local_70;
              if (local_70 != (longlong **)0x0) {
                *(uint *)((longlong)piVar17 + lVar14) =
                     (*(uint *)((longlong)piVar17 + lVar14) & 0xfffffff7) +
                     (uint)(iVar8 < *(int *)(local_70 + 4)) * 8;
              }
            }
            lVar16 = lVar16 + 1;
            piVar17 = *(int **)(lVar11 + 0x28);
            lVar14 = lVar14 + 0x70;
          } while (lVar16 < *piVar17);
        }
        local_80 = CONCAT44(local_80._4_4_,0x4001);
        local_a0 = piVar17;
        local_90 = pplVar13;
        uVar9 = FUN_140082d90(&local_a8,*(int **)(lVar11 + 0x20));
        if ((int)uVar9 != 0) {
          return 2;
        }
        piVar17 = *(int **)(lVar11 + 0x38);
        if (piVar17 == (int *)0x0 && (local_80 & 0x10) == 0) {
          uVar7 = (uint)local_80 & 0xffffbfee;
        }
        else {
          uVar7 = (uint)local_80 & 0xffffbfff;
          *(uint *)(lVar11 + 4) = (uint)local_80 & 0x8001000 | *(uint *)(lVar11 + 4) | 8;
        }
        uStack_98 = *(undefined8 *)(lVar11 + 0x20);
        uVar5 = local_80._4_4_;
        local_80 = CONCAT44(local_80._4_4_,uVar7) | 0x80;
        lVar14 = *(longlong *)(lVar11 + 0x40);
        if (lVar14 != 0) {
          if (piVar17 == (int *)0x0) {
LAB_1400858a8:
            FUN_1400117e0(plVar1);
            return 2;
          }
          local_80 = CONCAT44(uVar5,uVar7) & 0xfffffffff7ff2fef | 0x80;
          local_d8 = local_a8;
          local_d0 = FUN_140082ec0;
          local_c8 = (code *)0x0;
          if ((uVar7 & 0x80000) == 0) {
            local_c8 = FUN_1400853e0;
          }
          local_c0 = 0;
          iVar8 = *(int *)((longlong)local_a8 + 0x114) + *(int *)(lVar14 + 0x28);
          *(int *)((longlong)local_a8 + 0x114) = iVar8;
          local_b0 = &local_a8;
          if (*(int *)(*local_a8 + 0x94) < iVar8) {
            FUN_1400117e0(local_a8);
            return 2;
          }
          FUN_14007c080((longlong)&local_d8,lVar14);
          *(int *)((longlong)local_d8 + 0x114) =
               *(int *)((longlong)local_d8 + 0x114) - *(int *)(lVar14 + 0x28);
          *(uint *)(lVar14 + 4) = *(uint *)(lVar14 + 4) | (uint)local_80 & 0x8010;
          local_80 = CONCAT44(local_80._4_4_,uVar7 & 0x8009010 | (uint)local_80);
          if (0 < uStack_88._4_4_) {
            return 2;
          }
          if (0 < (int)local_d8[6]) {
            return 2;
          }
        }
        bVar6 = FUN_140082ca0(&local_a8,*(longlong *)(lVar11 + 0x30));
        if ((int)CONCAT71(extraout_var_00,bVar6) != 0) {
          return 2;
        }
        piVar10 = *(int **)(lVar11 + 0x28);
        iVar8 = *piVar10;
        if (0 < iVar8) {
          lVar16 = 0x68;
          lVar14 = 0;
          do {
            if ((*(byte *)((longlong)piVar10 + lVar16 + -0x20) & 4) != 0) {
              uVar9 = FUN_140082d90(&local_a8,*(int **)((longlong)piVar10 + lVar16));
              if ((int)uVar9 != 0) {
                return 2;
              }
              piVar10 = *(int **)(lVar11 + 0x28);
              iVar8 = *piVar10;
            }
            lVar14 = lVar14 + 1;
            lVar16 = lVar16 + 0x70;
          } while (lVar14 < iVar8);
        }
        if (1 < *(byte *)((longlong)plVar1 + 0x10c)) {
          for (lVar14 = *(longlong *)(lVar11 + 0x78); lVar14 != 0;
              lVar14 = *(longlong *)(lVar14 + 0x40)) {
            uVar9 = FUN_140082d90(&local_a8,*(int **)(lVar14 + 0x18));
            if ((int)uVar9 != 0) {
              return 2;
            }
            uVar9 = FUN_140082d90(&local_a8,*(int **)(lVar14 + 0x10));
            if ((int)uVar9 != 0) {
              return 2;
            }
          }
        }
        local_90 = (longlong **)0x0;
        local_80 = local_80 | 0x4001;
        if ((*(byte *)(lVar11 + 6) & 1) != 0) {
          lVar14 = *(longlong *)(*(longlong *)(lVar11 + 0x28) + 0x30);
          *(undefined8 *)(lVar11 + 0x48) = *(undefined8 *)(lVar14 + 0x48);
          *(undefined8 *)(lVar14 + 0x48) = 0;
        }
        if (((*(int **)(lVar11 + 0x48) != (int *)0x0) && (local_68 == 0 || iVar12 != 0)) &&
           (uVar9 = FUN_1400865b0(&local_a8,lVar11,*(int **)(lVar11 + 0x48),"ORDER"),
           (int)uVar9 != 0)) {
          return 2;
        }
        if (*(char *)(local_60 + 99) != '\0') {
          return 2;
        }
        local_80 = local_80 & 0xffffffffffffbfff;
        if (piVar17 != (int *)0x0) {
          uVar9 = FUN_1400865b0(&local_a8,lVar11,piVar17,"GROUP");
          if ((int)uVar9 != 0) {
            return 2;
          }
          if (*(char *)(local_60 + 99) != '\0') {
            return 2;
          }
          iVar8 = *piVar17;
          if (0 < iVar8) {
            plVar15 = (longlong *)(piVar17 + 2);
            do {
              if ((*(byte *)(*plVar15 + 4) & 0x10) != 0) goto LAB_1400858a8;
              plVar15 = plVar15 + 4;
              iVar8 = iVar8 + -1;
            } while (iVar8 != 0);
          }
        }
        lVar14 = *(longlong *)(lVar11 + 0x58);
        if ((lVar14 != 0) && (**(int **)(lVar11 + 0x20) != **(int **)(lVar14 + 0x20))) {
          FUN_140086860(plVar1,lVar14);
          return 2;
        }
        lVar11 = *(longlong *)(lVar11 + 0x50);
        iVar12 = iVar12 + 1;
      } while (lVar11 != 0);
      iVar12 = 2;
      if ((local_68 == 0) || (uVar9 = FUN_1400868c0(plVar1,param_2), (int)uVar9 == 0)) {
        iVar12 = 1;
      }
    }
  }
  return iVar12;
}

