
undefined8 * sqlite3VdbeExpandSql(long *param_1,____const_u8 param_2)

{
  int *piVar1;
  int iVar2;
  ushort uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  usize uVar8;
  undefined8 *puVar9;
  u8 uVar10;
  ulong uVar11;
  undefined8 uVar12;
  uint uVar13;
  long lVar14;
  ulong uVar15;
  long lVar16;
  ____const_u8 puVar17;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  long local_98;
  undefined8 local_90;
  long local_88;
  undefined8 *local_80;
  uint local_78;
  int local_74;
  uint local_70;
  undefined2 local_6c;
  int local_68;
  int local_64;
  
  lVar14 = *param_1;
  local_68 = 0;
  local_88 = 0;
  local_80 = (undefined8 *)0x0;
  local_74 = *(int *)(lVar14 + 0x88);
  local_70 = 0;
  local_6c = 0;
  local_78 = 0;
  if (*(int *)(lVar14 + 0xdc) < 2) {
    if ((short)param_1[4] == 0) {
      uVar8 = strlen(param_2);
      enlargeAndAppend(&local_88,param_2,(uint)uVar8 & 0x3fffffff);
    }
    else if (*param_2 != 0) {
      iVar7 = 1;
      do {
        iVar6 = 0;
        puVar17 = param_2;
        do {
          iVar4 = sqlite3GetToken(puVar17,&local_64);
          if (local_64 == 0x9b) goto LAB_0103e6ac;
          puVar17 = puVar17 + iVar4;
          iVar6 = iVar4 + iVar6;
        } while (*puVar17 != 0);
        iVar4 = 0;
LAB_0103e6ac:
        uVar11 = (ulong)local_70;
        if (local_70 + iVar6 < local_78) {
          if (iVar6 != 0) {
            local_70 = local_70 + iVar6;
            memcpyFast((____u8)((long)local_80 + uVar11),param_2,(long)iVar6);
          }
        }
        else {
          enlargeAndAppend(&local_88,param_2,iVar6);
        }
        if (iVar4 == 0) break;
        param_2 = param_2 + iVar6;
        if (*param_2 == 0x3f) {
          if (iVar4 < 2) {
            local_68 = iVar7;
          }
          else {
            sqlite3GetInt32(param_2 + 1,&local_68);
          }
        }
        else {
          lVar16 = param_1[0x17];
          if (lVar16 == 0) {
            local_68 = 0;
          }
          else {
            iVar2 = *(int *)(lVar16 + 4);
            iVar6 = 2;
            do {
              piVar1 = (int *)(lVar16 + (long)iVar6 * 4);
              iVar5 = strncmp((char *)(piVar1 + 2),(char *)param_2,(long)iVar4);
              if ((iVar5 == 0) && (*(char *)((long)(piVar1 + 2) + (long)iVar4) == '\0')) {
                local_68 = *piVar1;
                goto LAB_0103e7ac;
              }
              iVar6 = piVar1[1] + iVar6;
            } while (iVar6 < iVar2);
            local_68 = 0;
          }
        }
LAB_0103e7ac:
        lVar16 = param_1[0x11] + (long)local_68 * 0x38;
        if (iVar7 < local_68 + 1) {
          iVar7 = local_68 + 1;
        }
        uVar3 = *(ushort *)(lVar16 + -0x30);
        if ((uVar3 & 1) == 0) {
          if ((uVar3 & 0x24) == 0) {
            if ((uVar3 >> 3 & 1) == 0) {
              if ((uVar3 >> 1 & 1) == 0) {
                if ((uVar3 >> 0xe & 1) == 0) {
                  if (local_70 + 2 < local_78) {
                    *(undefined2 *)((long)local_80 + (ulong)local_70) = 0x2778;
                    local_70 = local_70 + 2;
                  }
                  else {
                    enlargeAndAppend(&local_88,"x\'",2);
                  }
                  uVar13 = *(uint *)(lVar16 + -0x2c);
                  if (0 < (int)uVar13) {
                    uVar11 = 0;
                    do {
                      sqlite3_str_appendf(&local_88,&DAT_010010c0,
                                          *(undefined1 *)(*(long *)(lVar16 + -0x28) + uVar11));
                      uVar11 = uVar11 + 1;
                    } while (uVar13 != uVar11);
                  }
                  if (local_70 + 1 < local_78) {
                    *(undefined1 *)((long)local_80 + (ulong)local_70) = 0x27;
                    local_70 = local_70 + 1;
                  }
                  else {
                    enlargeAndAppend(&local_88,"\'",1);
                  }
                }
                else {
                  sqlite3_str_appendf(&local_88,"zeroblob(%d)",*(undefined4 *)(lVar16 + -0x38));
                }
              }
              else if (*(char *)(lVar14 + 0x60) == '\x01') {
                sqlite3_str_appendf(&local_88,"\'%.*q\'",*(undefined4 *)(lVar16 + -0x2c),
                                    *(undefined8 *)(lVar16 + -0x28));
              }
              else {
                local_90 = 0;
                uStack_a8 = 0;
                local_b0 = 0;
                local_a0 = 0;
                uStack_b8 = 0;
                local_c0 = 0;
                local_98 = lVar14;
                sqlite3VdbeMemSetStr
                          (&local_c0,*(undefined8 *)(lVar16 + -0x28),(long)*(int *)(lVar16 + -0x2c),
                           *(char *)(lVar14 + 0x60),0);
                if (((((ushort)uStack_b8 >> 1 & 1) != 0) && (uStack_b8._2_1_ != '\x01')) &&
                   (iVar6 = sqlite3VdbeMemTranslate(&local_c0,1), iVar6 == 7)) {
                  local_78 = 0;
                  local_6c = CONCAT11(local_6c._1_1_,7);
                }
                sqlite3_str_appendf(&local_88,"\'%.*q\'",uStack_b8._4_4_,local_b0);
                if ((uStack_b8 & 0x2400) != 0 || (int)local_a0 != 0) {
                  vdbeMemClear(&local_c0);
                }
              }
            }
            else {
              sqlite3_str_appendf(*(undefined8 *)(lVar16 + -0x38),&local_88,"%!.15g");
            }
          }
          else {
            sqlite3_str_appendf(&local_88,"%lld",*(undefined8 *)(lVar16 + -0x38));
          }
        }
        else if (local_70 + 4 < local_78) {
          *(undefined4 *)((long)local_80 + (ulong)local_70) = 0x4c4c554e;
          local_70 = local_70 + 4;
        }
        else {
          enlargeAndAppend(&local_88,"NULL",4);
        }
        param_2 = param_2 + iVar4;
      } while (*param_2 != 0);
    }
  }
  else {
    uVar10 = *param_2;
    while (uVar10 != 0) {
      lVar14 = 0x100000000;
      uVar11 = 1;
      do {
        uVar15 = uVar11;
        lVar16 = lVar14;
        if (uVar10 == 10) break;
        uVar10 = param_2[uVar15];
        lVar14 = lVar16 + 0x100000000;
        uVar11 = uVar15 + 1;
      } while (uVar10 != 0);
      if (local_70 + 3 < local_78) {
        *(undefined1 *)((undefined2 *)((long)local_80 + (ulong)local_70) + 1) = 0x20;
        *(undefined2 *)((long)local_80 + (ulong)local_70) = 0x2d2d;
        local_70 = local_70 + 3;
      }
      else {
        enlargeAndAppend(&local_88,&DAT_0100603e,3);
      }
      uVar11 = (ulong)local_70;
      uVar13 = (int)uVar15 + local_70;
      if (uVar13 < local_78) {
        if ((int)uVar15 != 0) {
          local_70 = uVar13;
          memcpyFast((____u8)((long)local_80 + uVar11),param_2,lVar16 >> 0x20);
        }
      }
      else {
        enlargeAndAppend(&local_88,param_2,uVar15 & 0xffffffff);
      }
      param_2 = param_2 + uVar15;
      uVar10 = *param_2;
    }
  }
  puVar9 = local_80;
  if ((char)local_6c == '\0') {
    if (local_80 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    *(undefined1 *)((long)local_80 + (ulong)local_70) = 0;
    if (local_74 == 0) {
      return local_80;
    }
    if ((local_6c._1_1_ >> 2 & 1) == 0) {
      puVar9 = (undefined8 *)strAccumFinishRealloc(&local_88);
      return puVar9;
    }
    return local_80;
  }
  if ((local_6c._1_1_ >> 2 & 1) == 0) {
    return (undefined8 *)0x0;
  }
  if (local_80 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  if (local_88 != 0) {
    if (*(long *)(local_88 + 0x2f8) != 0) {
      measureAllocationSize(local_88,local_80);
      return (undefined8 *)0x0;
    }
    if (local_80 < *(undefined8 **)(local_88 + 0x1e8)) {
      if (*(undefined8 **)(local_88 + 0x1d8) <= local_80) {
        uVar12 = *(undefined8 *)(local_88 + 0x1d0);
        *(undefined8 **)(local_88 + 0x1d0) = local_80;
        *local_80 = uVar12;
        return (undefined8 *)0x0;
      }
      if (*(undefined8 **)(local_88 + 0x1e0) <= local_80) {
        uVar12 = *(undefined8 *)(local_88 + 0x1c0);
        *(undefined8 **)(local_88 + 0x1c0) = local_80;
        *local_80 = uVar12;
        return (undefined8 *)0x0;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar7 = (*DAT_01118580)(local_80);
    sqlite3Stat = sqlite3Stat - iVar7;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar9);
  return (undefined8 *)0x0;
}

