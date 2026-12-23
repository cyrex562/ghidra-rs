
undefined8 * FUN_14000fbe0(longlong *param_1,byte *param_2)

{
  byte *pbVar1;
  uint *puVar2;
  ushort uVar3;
  longlong lVar4;
  byte bVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  ulonglong uVar9;
  undefined8 uVar10;
  undefined8 *puVar11;
  byte *pbVar12;
  int iVar13;
  uint uVar14;
  char *_Str1;
  longlong lVar15;
  longlong local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  longlong lStack_b0;
  undefined8 local_a8;
  longlong *local_98;
  size_t local_90;
  uint local_84;
  uint local_80;
  uint local_7c;
  longlong local_78;
  undefined8 *puStack_70;
  uint local_68;
  int local_64;
  uint local_60;
  ushort local_5c;
  
  local_80 = 0;
  lVar4 = *param_1;
  local_64 = *(int *)(lVar4 + 0x88);
  local_78 = 0;
  puStack_70 = (undefined8 *)0x0;
  local_68 = 0;
  local_60 = 0;
  local_5c = 0;
  if (*(int *)(lVar4 + 0xe4) < 2) {
    if ((short)param_1[4] == 0) {
      uVar7 = FUN_1400d1d60((longlong)param_2);
      FUN_140005af0(&local_78,(undefined8 *)param_2,uVar7 & 0x3fffffff);
    }
    else if (*param_2 != 0) {
      uVar7 = 1;
      local_98 = param_1;
      do {
        iVar8 = 0;
        pbVar12 = param_2;
        do {
          uVar9 = FUN_140052c50(pbVar12,&local_84);
          iVar13 = (int)uVar9;
          if (local_84 == 0x9b) goto LAB_14000fdcb;
          iVar8 = iVar8 + iVar13;
          pbVar1 = pbVar12 + iVar13;
          pbVar12 = pbVar12 + iVar13;
        } while (*pbVar1 != 0);
        iVar13 = 0;
LAB_14000fdcb:
        uVar9 = (ulonglong)local_60;
        if (local_60 + iVar8 < local_68) {
          if (iVar8 != 0) {
            local_60 = local_60 + iVar8;
            FUN_1400d2d90((undefined8 *)(uVar9 + (longlong)puStack_70),(undefined8 *)param_2,
                          (longlong)iVar8);
          }
        }
        else {
          FUN_140005af0(&local_78,(undefined8 *)param_2,iVar8);
        }
        if (iVar13 == 0) break;
        pbVar12 = param_2 + iVar8;
        local_90 = (size_t)iVar13;
        if (*pbVar12 == 0x3f) {
          if (iVar13 < 2) {
            local_80 = uVar7;
          }
          else {
            FUN_14004f7b0(pbVar12 + 1,&local_80);
          }
        }
        else {
          lVar15 = param_1[0x17];
          uVar14 = 0;
          if (lVar15 != 0) {
            iVar8 = *(int *)(lVar15 + 4);
            iVar13 = 2;
            local_7c = uVar7;
            do {
              puVar2 = (uint *)(lVar15 + (longlong)iVar13 * 4);
              _Str1 = (char *)(lVar15 + (longlong)iVar13 * 4 + 8);
              iVar6 = strncmp(_Str1,(char *)pbVar12,local_90);
              if ((iVar6 == 0) && (_Str1[local_90] == '\0')) {
                uVar14 = *puVar2;
                break;
              }
              iVar13 = iVar13 + puVar2[1];
            } while (iVar13 < iVar8);
            param_1 = local_98;
            uVar7 = local_7c;
          }
          local_80 = uVar14;
        }
        if ((int)uVar7 < (int)(local_80 + 1)) {
          uVar7 = local_80 + 1;
        }
        uVar3 = *(ushort *)(param_1[0x11] + -0x30 + (longlong)(int)local_80 * 0x38);
        if ((uVar3 & 1) == 0) {
          lVar15 = param_1[0x11] + (longlong)(int)local_80 * 0x38;
          if ((uVar3 & 0x24) == 0) {
            if ((uVar3 & 8) == 0) {
              if ((uVar3 & 2) == 0) {
                if ((uVar3 & 0x4000) == 0) {
                  local_7c = uVar7;
                  if (local_60 + 2 < local_68) {
                    *(undefined2 *)((longlong)puStack_70 + (ulonglong)local_60) = 0x2778;
                    local_60 = local_60 + 2;
                  }
                  else {
                    FUN_140005af0(&local_78,(undefined8 *)&DAT_1400fff78,2);
                  }
                  iVar8 = *(int *)(lVar15 + -0x2c);
                  if (0 < (longlong)iVar8) {
                    lVar15 = 0;
                    do {
                      FUN_1400058e0();
                      lVar15 = lVar15 + 1;
                    } while (iVar8 != lVar15);
                  }
                  if (local_60 + 1 < local_68) {
                    *(undefined1 *)((longlong)puStack_70 + (ulonglong)local_60) = 0x27;
                    local_60 = local_60 + 1;
                  }
                  else {
                    FUN_140005af0(&local_78,(undefined8 *)&DAT_1400fff80,1);
                  }
                  uVar7 = local_7c;
                }
                else {
                  FUN_1400058e0();
                }
              }
              else if (*(char *)(lVar4 + 0x60) == '\x01') {
                FUN_1400058e0();
              }
              else {
                local_b8 = 0;
                local_c8 = 0;
                uStack_c0 = 0;
                local_d8 = 0;
                uStack_d0 = 0;
                local_a8 = 0;
                lStack_b0 = lVar4;
                FUN_14000d980(&local_d8,*(undefined8 **)(lVar15 + -0x28),
                              (longlong)*(int *)(lVar15 + -0x2c),*(char *)(lVar4 + 0x60),
                              (undefined *)0x0);
                if ((((uStack_d0 & 2) != 0) && (uStack_d0._2_1_ != '\x01')) &&
                   (uVar10 = FUN_140033500(&local_d8,'\x01'), (int)uVar10 == 7)) {
                  local_5c = CONCAT11(local_5c._1_1_,7);
                  local_68 = 0;
                }
                FUN_1400058e0();
                if (((uStack_d0 & 0x2400) != 0) || ((int)local_b8 != 0)) {
                  FUN_140032b50(&local_d8);
                }
              }
            }
            else {
              FUN_1400058e0();
            }
          }
          else {
            FUN_1400058e0();
          }
        }
        else if (local_60 + 4 < local_68) {
          *(undefined4 *)((longlong)puStack_70 + (ulonglong)local_60) = 0x4c4c554e;
          local_60 = local_60 + 4;
        }
        else {
          FUN_140005af0(&local_78,(undefined8 *)&DAT_1400fd295,4);
        }
        param_2 = pbVar12 + local_90;
      } while (*param_2 != 0);
    }
  }
  else {
    bVar5 = *param_2;
    if (bVar5 != 0) {
      do {
        lVar4 = 0x100000000;
        iVar8 = -1;
        pbVar12 = param_2;
        do {
          iVar13 = iVar8;
          lVar15 = lVar4;
          pbVar12 = pbVar12 + 1;
          if (bVar5 == 10) break;
          bVar5 = *pbVar12;
          lVar4 = lVar15 + 0x100000000;
          iVar8 = iVar13 + -1;
        } while (bVar5 != 0);
        if (local_60 + 3 < local_68) {
          *(undefined1 *)((longlong)puStack_70 + (ulonglong)local_60 + 2) = 0x20;
          *(undefined2 *)((longlong)puStack_70 + (ulonglong)local_60) = 0x2d2d;
          local_60 = local_60 + 3;
        }
        else {
          FUN_140005af0(&local_78,(undefined8 *)&DAT_1400fff60,3);
        }
        if (local_60 - iVar13 < local_68) {
          if (iVar13 != 0) {
            uVar9 = (ulonglong)local_60;
            local_60 = local_60 - iVar13;
            FUN_1400d2d90((undefined8 *)(uVar9 + (longlong)puStack_70),(undefined8 *)param_2,
                          lVar15 >> 0x20);
          }
        }
        else {
          FUN_140005af0(&local_78,(undefined8 *)param_2,-iVar13);
        }
        bVar5 = *pbVar12;
        param_2 = pbVar12;
      } while (bVar5 != 0);
    }
  }
  puVar11 = puStack_70;
  if ((char)local_5c == '\0') {
    if (puStack_70 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    *(undefined1 *)((longlong)puStack_70 + (ulonglong)local_60) = 0;
    if (local_64 == 0) {
      return puStack_70;
    }
    if ((local_5c & 0x400) == 0) {
      puVar11 = FUN_14001d270(&local_78);
      return puVar11;
    }
    return puStack_70;
  }
  if ((local_5c & 0x400) == 0) {
    return (undefined8 *)0x0;
  }
  if (puStack_70 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  if (local_78 != 0) {
    if (*(longlong *)(local_78 + 0x300) != 0) {
      FUN_14001cf80(local_78,(ulonglong)puStack_70);
      return (undefined8 *)0x0;
    }
    if (puStack_70 < *(undefined8 **)(local_78 + 0x1f0)) {
      if (*(undefined8 **)(local_78 + 0x1e0) <= puStack_70) {
        *puStack_70 = *(undefined8 *)(local_78 + 0x1d8);
        *(undefined8 **)(local_78 + 0x1d8) = puStack_70;
        return (undefined8 *)0x0;
      }
      if (*(undefined8 **)(local_78 + 0x1e8) <= puStack_70) {
        *puStack_70 = *(undefined8 *)(local_78 + 0x1c8);
        *(undefined8 **)(local_78 + 0x1c8) = puStack_70;
        return (undefined8 *)0x0;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(puStack_70);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar11);
  return (undefined8 *)0x0;
}

