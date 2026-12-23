
/* WARNING: Type propagation algorithm not settling */

undefined8 sqlite3_db_status(long param_1,uint param_2,uint *param_3,int *param_4,int param_5)

{
  ushort uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  long *plVar6;
  undefined8 *puVar7;
  ulong uVar8;
  long *plVar9;
  long *plVar10;
  long *plVar11;
  int iVar12;
  long *plVar13;
  long lVar14;
  long *plVar15;
  ulong uVar16;
  undefined8 *puVar17;
  long lVar18;
  long lVar19;
  uint uVar20;
  long lVar21;
  uint local_68;
  uint local_64;
  
  uVar16 = (ulong)param_2;
  if ((int)param_2 < 7) {
    if ((int)param_2 < 3) {
      if (param_2 == 0) {
        plVar15 = *(long **)(param_1 + 0x1b8);
        if (plVar15 == (long *)0x0) {
          iVar4 = 0;
          plVar6 = *(long **)(param_1 + 0x1c0);
        }
        else {
          iVar4 = 0;
          plVar6 = plVar15;
          do {
            plVar6 = (long *)*plVar6;
            iVar4 = iVar4 + 1;
          } while (plVar6 != (long *)0x0);
          plVar6 = *(long **)(param_1 + 0x1c0);
        }
        if (plVar6 == (long *)0x0) {
          iVar2 = -1;
          plVar9 = *(long **)(param_1 + 0x1c8);
        }
        else {
          iVar2 = -1;
          plVar9 = plVar6;
          do {
            plVar9 = (long *)*plVar9;
            iVar2 = iVar2 + 1;
          } while (plVar9 != (long *)0x0);
          plVar9 = *(long **)(param_1 + 0x1c8);
        }
        if (plVar9 == (long *)0x0) {
          iVar3 = 0;
          plVar11 = *(long **)(param_1 + 0x1d0);
        }
        else {
          iVar3 = 0;
          plVar11 = plVar9;
          do {
            plVar11 = (long *)*plVar11;
            iVar3 = iVar3 + 1;
          } while (plVar11 != (long *)0x0);
          plVar11 = *(long **)(param_1 + 0x1d0);
        }
        if (plVar11 == (long *)0x0) {
          iVar12 = -1;
        }
        else {
          iVar12 = -1;
          plVar13 = plVar11;
          do {
            plVar13 = (long *)*plVar13;
            iVar12 = iVar12 + 1;
          } while (plVar13 != (long *)0x0);
        }
        if (param_4 != (int *)0x0) {
          *param_4 = *(int *)(param_1 + 0x1a4) - (iVar3 + iVar4);
        }
        *param_3 = (*(int *)(param_1 + 0x1a4) - (iVar2 + iVar3 + iVar4 + iVar12)) - 2;
        if (param_5 != 0) {
          if (plVar6 != (long *)0x0) {
            plVar13 = plVar6;
            do {
              plVar10 = plVar13;
              plVar13 = (long *)*plVar10;
            } while (plVar13 != (long *)0x0);
            *plVar10 = (long)plVar15;
            *(long **)(param_1 + 0x1b8) = plVar6;
            *(undefined8 *)(param_1 + 0x1c0) = 0;
          }
          if (plVar11 != (long *)0x0) {
            plVar15 = plVar11;
            do {
              plVar6 = plVar15;
              plVar15 = (long *)*plVar6;
            } while (plVar15 != (long *)0x0);
            *plVar6 = (long)plVar9;
            *(long **)(param_1 + 0x1c8) = plVar11;
            *(undefined8 *)(param_1 + 0x1d0) = 0;
            return 0;
          }
        }
        return 0;
      }
      if (param_2 == 1) {
LAB_01030558:
        uVar16 = (ulong)*(uint *)(param_1 + 0x28);
        if ((int)*(uint *)(param_1 + 0x28) < 1) {
          uVar20 = 0;
        }
        else {
          puVar17 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
          uVar8 = uVar16;
          do {
            puVar7 = (undefined8 *)*puVar17;
            if (puVar7 != (undefined8 *)0x0) {
              *(undefined8 *)(puVar7[1] + 8) = *puVar7;
            }
            uVar8 = uVar8 - 1;
            puVar17 = puVar17 + 4;
          } while (uVar8 != 0);
          lVar19 = 0;
          uVar20 = 0;
          lVar21 = 8;
          do {
            lVar14 = *(long *)(*(long *)(param_1 + 0x20) + lVar21);
            if (lVar14 != 0) {
              lVar18 = **(long **)(lVar14 + 8);
              iVar4 = *(int *)(lVar18 + 0xc0);
              uVar1 = *(ushort *)(lVar18 + 0xb0);
              iVar2 = (*DAT_01118620)(*(undefined8 *)(*(long *)(lVar18 + 0x118) + 0x40));
              iVar3 = (*DAT_01118580)(lVar18);
              iVar4 = iVar3 + (iVar4 + (uint)uVar1 + 0x70) * iVar2 + *(int *)(lVar18 + 0xc0);
              iVar2 = iVar4;
              if (param_2 == 0xb) {
                iVar3 = *(int *)(*(long *)(lVar14 + 8) + 0x68);
                iVar2 = 0;
                if (iVar3 != 0) {
                  iVar2 = iVar4 / iVar3;
                }
              }
              uVar16 = (ulong)*(uint *)(param_1 + 0x28);
              uVar20 = iVar2 + uVar20;
            }
            lVar19 = lVar19 + 1;
            lVar21 = lVar21 + 0x20;
          } while (lVar19 < (int)uVar16);
        }
        *param_3 = uVar20;
        *param_4 = 0;
        return 0;
      }
      if (param_2 != 2) {
        return 1;
      }
      uVar16 = (ulong)*(uint *)(param_1 + 0x28);
      local_64 = 0;
      if ((int)*(uint *)(param_1 + 0x28) < 1) {
        local_64 = 0;
      }
      else {
        puVar17 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
        do {
          puVar7 = (undefined8 *)*puVar17;
          if (puVar7 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar7[1] + 8) = *puVar7;
          }
          uVar16 = uVar16 - 1;
          puVar17 = puVar17 + 4;
        } while (uVar16 != 0);
        lVar19 = 0;
        *(uint **)(param_1 + 0x2f8) = &local_64;
        do {
          lVar21 = *(long *)(*(long *)(param_1 + 0x20) + lVar19 * 0x20 + 0x18);
          if (lVar21 != 0) {
            iVar4 = (*DAT_01118588)(0x20);
            local_64 = local_64 +
                       (*(int *)(lVar21 + 0x3c) + *(int *)(lVar21 + 0xc) +
                       *(int *)(lVar21 + 0x24) + *(int *)(lVar21 + 0x54)) * iVar4;
            iVar4 = 0;
            if (*(long *)(lVar21 + 0x18) != 0) {
              iVar4 = (*DAT_01118580)();
            }
            local_64 = local_64 + iVar4;
            if (*(long *)(lVar21 + 0x48) == 0) {
              iVar4 = 0;
            }
            else {
              iVar4 = (*DAT_01118580)(*(long *)(lVar21 + 0x48));
            }
            local_64 = local_64 + iVar4;
            if (*(long *)(lVar21 + 0x30) == 0) {
              iVar4 = 0;
            }
            else {
              iVar4 = (*DAT_01118580)(*(long *)(lVar21 + 0x30));
            }
            local_64 = local_64 + iVar4;
            if (*(long *)(lVar21 + 0x60) == 0) {
              iVar4 = 0;
            }
            else {
              iVar4 = (*DAT_01118580)(*(long *)(lVar21 + 0x60));
            }
            local_64 = local_64 + iVar4;
            for (plVar15 = *(long **)(lVar21 + 0x40); plVar15 != (long *)0x0;
                plVar15 = (long *)*plVar15) {
              sqlite3DeleteTrigger(param_1,plVar15[2]);
            }
            for (plVar15 = *(long **)(lVar21 + 0x10); plVar15 != (long *)0x0;
                plVar15 = (long *)*plVar15) {
              lVar21 = plVar15[2];
              if ((lVar21 != 0) &&
                 ((*(long *)(param_1 + 0x2f8) != 0 ||
                  (iVar4 = *(int *)(lVar21 + 0x2c) + -1, *(int *)(lVar21 + 0x2c) = iVar4, iVar4 == 0
                  )))) {
                deleteTable(param_1);
              }
            }
          }
          lVar19 = lVar19 + 1;
        } while (lVar19 < *(int *)(param_1 + 0x28));
      }
      *(undefined8 *)(param_1 + 0x2f8) = 0;
    }
    else {
      if (param_2 - 4 < 3) {
        param_1 = param_1 + (ulong)param_2 * 4;
        *param_3 = 0;
        *param_4 = *(int *)(param_1 + 0x198);
        if (param_5 == 0) {
          return 0;
        }
        *(undefined4 *)(param_1 + 0x198) = 0;
        return 0;
      }
      if (param_2 != 3) {
        return 1;
      }
      puVar17 = *(undefined8 **)(param_1 + 8);
      local_68 = 0;
      *(uint **)(param_1 + 0x2f8) = &local_68;
      if (puVar17 == (undefined8 *)0x0) {
        local_64 = 0;
      }
      else {
        do {
          sqlite3VdbeClearObject(param_1,puVar17);
          if (*(long *)(param_1 + 0x2f8) == 0) {
            if (puVar17 < *(undefined8 **)(param_1 + 0x1e8)) {
              if (puVar17 < *(undefined8 **)(param_1 + 0x1d8)) {
                if (puVar17 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010306c0;
                uVar5 = *(undefined8 *)(param_1 + 0x1c0);
                *(undefined8 **)(param_1 + 0x1c0) = puVar17;
                *puVar17 = uVar5;
              }
              else {
                uVar5 = *(undefined8 *)(param_1 + 0x1d0);
                *(undefined8 **)(param_1 + 0x1d0) = puVar17;
                *puVar17 = uVar5;
              }
            }
            else {
LAB_010306c0:
              if (sqlite3Config != 0) {
                iVar4 = (*DAT_01118580)(puVar17);
                sqlite3Stat = sqlite3Stat - iVar4;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar17);
            }
          }
          else {
            measureAllocationSize(param_1,puVar17);
          }
          puVar17 = (undefined8 *)puVar17[2];
        } while (puVar17 != (undefined8 *)0x0);
        local_64 = local_68;
      }
      *(undefined8 *)(param_1 + 0x2f8) = 0;
    }
  }
  else {
    if (9 < (int)param_2) {
      if (param_2 == 10) {
        lVar19 = *(long *)(param_1 + 0x2f0);
        *param_4 = 0;
        if (lVar19 < 1) {
          local_64 = (uint)(0 < *(long *)(param_1 + 0x2e8));
        }
        else {
          local_64 = 1;
        }
        goto LAB_010305a0;
      }
      if (param_2 == 0xb) goto LAB_01030558;
      if (param_2 != 0xc) {
        return 1;
      }
      uVar16 = 10;
    }
    iVar4 = *(int *)(param_1 + 0x28);
    if (iVar4 < 1) {
      local_64 = 0;
    }
    else {
      lVar19 = 0;
      local_64 = 0;
      plVar15 = (long *)(*(long *)(param_1 + 0x20) + 8);
      do {
        if (*plVar15 != 0) {
          lVar21 = **(long **)(*plVar15 + 8) + uVar16 * 4;
          local_64 = *(int *)(lVar21 + 0xd4) + local_64;
          if (param_5 != 0) {
            *(undefined4 *)(lVar21 + 0xd4) = 0;
            iVar4 = *(int *)(param_1 + 0x28);
          }
        }
        lVar19 = lVar19 + 1;
        plVar15 = plVar15 + 4;
      } while (lVar19 < iVar4);
    }
  }
  *param_4 = 0;
LAB_010305a0:
  *param_3 = local_64;
  return 0;
}

