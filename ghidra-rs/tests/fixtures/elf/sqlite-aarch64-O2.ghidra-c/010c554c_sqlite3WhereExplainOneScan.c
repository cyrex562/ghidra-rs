
void sqlite3WhereExplainOneScan(undefined8 *param_1,long param_2,long param_3,uint param_4)

{
  char *pcVar1;
  ushort uVar2;
  ushort uVar3;
  short sVar4;
  bool bVar5;
  undefined1 *puVar6;
  char *pcVar7;
  ulong uVar8;
  uint uVar9;
  undefined8 *puVar10;
  long lVar11;
  ulong uVar12;
  long lVar13;
  long lVar14;
  undefined1 auStack_e4 [100];
  undefined8 local_80;
  undefined1 *local_78;
  undefined8 local_70;
  uint local_68;
  undefined2 local_64;
  
  puVar10 = param_1;
  if ((undefined8 *)param_1[0x14] != (undefined8 *)0x0) {
    puVar10 = (undefined8 *)param_1[0x14];
  }
  if (*(char *)((long)puVar10 + 0x10b) != '\x02') {
    return;
  }
  lVar14 = *(long *)(param_3 + 0x50);
  uVar9 = *(uint *)(lVar14 + 0x28);
  if ((uVar9 >> 0xd & 1) != 0) {
    return;
  }
  if ((param_4 >> 5 & 1) != 0) {
    return;
  }
  param_2 = param_2 + (ulong)*(byte *)(param_3 + 0x34) * 0x70;
  local_80 = *param_1;
  if (((uVar9 & 0x30) == 0) && (((uVar9 >> 10 & 1) != 0 || (*(short *)(lVar14 + 0x18) == 0)))) {
    bVar5 = (param_4 & 3) != 0;
  }
  else {
    bVar5 = true;
  }
  local_78 = auStack_e4;
  local_64 = 0x100;
  lVar13 = param_1[2];
  pcVar7 = "SEARCH";
  if (!bVar5) {
    pcVar7 = "SCAN";
  }
  local_68 = 0;
  local_70 = 0x3b9aca0000000064;
  sqlite3_str_appendf(&local_80,"%s %S",pcVar7,param_2 + 8);
  if ((uVar9 & 0x500) == 0) {
    puVar10 = *(undefined8 **)(lVar14 + 0x20);
    if ((*(char *)(*(long *)(param_2 + 0x28) + 0x30) < '\0') &&
       ((*(ushort *)((long)puVar10 + 99) & 3) == 2)) {
      if (!bVar5) goto LAB_010c59b8;
      pcVar7 = "PRIMARY KEY";
    }
    else if ((uVar9 >> 0x11 & 1) == 0) {
      if ((uVar9 >> 0xe & 1) == 0) {
        pcVar7 = "INDEX %s";
        if ((uVar9 & 0x40) != 0) {
          pcVar7 = "COVERING INDEX %s";
        }
      }
      else {
        pcVar7 = "AUTOMATIC COVERING INDEX";
      }
    }
    else {
      pcVar7 = "AUTOMATIC PARTIAL COVERING INDEX";
    }
    if (local_68 + 7 < (uint)local_70) {
      *(undefined4 *)((long)(local_78 + local_68) + 3) = 0x20474e49;
      *(undefined4 *)(local_78 + local_68) = 0x49535520;
      local_68 = local_68 + 7;
    }
    else {
      enlargeAndAppend(&local_80," USING ",7);
    }
    sqlite3_str_appendf(&local_80,pcVar7,*puVar10);
    uVar2 = *(ushort *)(lVar14 + 0x18);
    uVar12 = (ulong)uVar2;
    lVar11 = *(long *)(lVar14 + 0x20);
    uVar3 = *(ushort *)(lVar14 + 0x2e);
    if ((uVar2 != 0) || ((*(byte *)(lVar14 + 0x28) & 0x30) != 0)) {
      if (local_68 + 2 < (uint)local_70) {
        *(undefined2 *)(local_78 + local_68) = 0x2820;
        local_68 = local_68 + 2;
      }
      else {
        enlargeAndAppend(&local_80,&DAT_01005735,2);
      }
      if (uVar2 != 0) {
        sVar4 = **(short **)(lVar11 + 8);
        if (sVar4 == -2) {
          pcVar7 = "<expr>";
        }
        else if (sVar4 == -1) {
          pcVar7 = "rowid";
        }
        else {
          pcVar7 = *(char **)(*(long *)(*(long *)(lVar11 + 0x18) + 8) + (long)sVar4 * 0x10);
        }
        pcVar1 = "%s=?";
        if (uVar3 != 0) {
          pcVar1 = "ANY(%s)";
        }
        sqlite3_str_appendf(&local_80,pcVar1,pcVar7);
        if (uVar2 == 1) {
          uVar12 = 1;
        }
        else {
          uVar8 = 1;
          do {
            sVar4 = *(short *)(*(long *)(lVar11 + 8) + uVar8 * 2);
            if (sVar4 == -2) {
              pcVar7 = "<expr>";
            }
            else if (sVar4 == -1) {
              pcVar7 = "rowid";
            }
            else {
              pcVar7 = *(char **)(*(long *)(*(long *)(lVar11 + 0x18) + 8) + (long)sVar4 * 0x10);
            }
            if (local_68 + 5 < (uint)local_70) {
              *(undefined1 *)((long)(local_78 + local_68) + 4) = 0x20;
              *(undefined4 *)(local_78 + local_68) = 0x444e4120;
              local_68 = local_68 + 5;
            }
            else {
              enlargeAndAppend(&local_80," AND ",5);
            }
            pcVar1 = "ANY(%s)";
            if (uVar3 <= uVar8) {
              pcVar1 = "%s=?";
            }
            sqlite3_str_appendf(&local_80,pcVar1,pcVar7);
            uVar8 = uVar8 + 1;
          } while (uVar12 != uVar8);
        }
      }
      uVar9 = *(uint *)(lVar14 + 0x28);
      uVar8 = uVar12;
      if ((uVar9 >> 5 & 1) != 0) {
        explainAppendTerm(&local_80,lVar11,*(undefined2 *)(lVar14 + 0x1a),uVar12,uVar12,
                          &DAT_01004a88);
        uVar9 = *(uint *)(lVar14 + 0x28);
        uVar8 = 1;
      }
      if ((uVar9 >> 4 & 1) != 0) {
        explainAppendTerm(&local_80,lVar11,*(undefined2 *)(lVar14 + 0x1c),uVar12,uVar8,"<");
      }
      if (local_68 + 1 < (uint)local_70) {
        local_78[local_68] = 0x29;
        local_68 = local_68 + 1;
      }
      else {
        enlargeAndAppend(&local_80,&DAT_01005733,1);
      }
    }
  }
  else if (((uVar9 >> 8 & 1) == 0) || ((uVar9 & 0xf) == 0)) {
    if ((uVar9 >> 10 & 1) != 0) {
      sqlite3_str_appendf(&local_80," VIRTUAL TABLE INDEX %d:%s",*(undefined4 *)(lVar14 + 0x18),
                          *(undefined8 *)(lVar14 + 0x20));
    }
  }
  else {
    if ((uVar9 & 5) == 0) {
      if ((uVar9 & 0x30) == 0x30) {
        pcVar7 = ">? AND rowid<";
      }
      else {
        pcVar7 = "<";
        if ((uVar9 & 0x20) != 0) {
          pcVar7 = ">";
        }
      }
    }
    else {
      pcVar7 = "=";
    }
    sqlite3_str_appendf(&local_80," USING INTEGER PRIMARY KEY (rowid%s?)",pcVar7);
  }
LAB_010c59b8:
  if (local_78 != (undefined1 *)0x0) {
    local_78[local_68] = 0;
    if ((local_70._4_4_ != 0) && ((local_64._1_1_ >> 2 & 1) == 0)) {
      puVar6 = (undefined1 *)strAccumFinishRealloc(&local_80);
      goto LAB_010c59f0;
    }
  }
  puVar6 = local_78;
LAB_010c59f0:
  sqlite3VdbeAddOp4(lVar13,0xb4,*(undefined4 *)(lVar13 + 0x98),*(undefined4 *)(param_1 + 0x23),0,
                    puVar6,0xfffffff9);
  return;
}

