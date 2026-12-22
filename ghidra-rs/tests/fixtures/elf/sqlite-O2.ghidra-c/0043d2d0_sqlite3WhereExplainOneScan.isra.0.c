
void sqlite3WhereExplainOneScan_isra_0(undefined8 *param_1,long param_2,long param_3,ulong param_4)

{
  long lVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  short sVar5;
  long lVar6;
  long lVar7;
  bool bVar8;
  uint uVar9;
  undefined8 *puVar10;
  undefined1 *puVar11;
  uint uVar12;
  long lVar13;
  char *pcVar14;
  char *pcVar15;
  uint uVar16;
  long in_FS_OFFSET;
  undefined8 local_c8;
  undefined1 *local_c0;
  undefined8 local_b8;
  uint local_b0;
  ushort local_ac;
  undefined1 local_a8 [104];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puVar10 = (undefined8 *)param_1[0x14];
  if ((undefined8 *)param_1[0x14] == (undefined8 *)0x0) {
    puVar10 = param_1;
  }
  if (*(char *)((long)puVar10 + 0x10b) != '\x02') goto LAB_0043d309;
  lVar6 = *(long *)(param_3 + 0x50);
  uVar12 = *(uint *)(lVar6 + 0x28);
  if (((uVar12 & 0x2000) != 0) || ((param_4 & 0x20) != 0)) goto LAB_0043d309;
  bVar2 = *(byte *)(param_3 + 0x34);
  lVar7 = param_1[2];
  local_c8 = *param_1;
  lVar1 = param_2 + 8 + (ulong)bVar2 * 0x70;
  if ((uVar12 & 0x30) == 0) {
    if ((uVar12 & 0x400) == 0) {
      if ((*(short *)(lVar6 + 0x18) == 0) && ((param_4 & 3) == 0)) goto LAB_0043d714;
      goto LAB_0043d498;
    }
    if ((param_4 & 3) == 0) {
LAB_0043d714:
      bVar8 = false;
      pcVar14 = "SCAN";
      goto LAB_0043d4a5;
    }
    local_c0 = local_a8;
    local_b8 = 0x3b9aca0000000064;
    local_ac = 0x100;
    local_b0 = 0;
    sqlite3_str_appendf(&local_c8,"%s %S","SEARCH",lVar1);
    if (((uVar12 & 0x100) == 0) || ((uVar12 & 0xf) == 0)) goto LAB_0043d6de;
LAB_0043d3fe:
    pcVar14 = "=";
    if ((((uVar12 & 5) == 0) && (pcVar14 = ">? AND rowid<", (uVar12 & 0x30) != 0x30)) &&
       (pcVar14 = "<", (uVar12 & 0x20) != 0)) {
      pcVar14 = ">";
    }
    sqlite3_str_appendf(&local_c8," USING INTEGER PRIMARY KEY (rowid%s?)",pcVar14);
  }
  else {
LAB_0043d498:
    bVar8 = true;
    pcVar14 = "SEARCH";
LAB_0043d4a5:
    local_c0 = local_a8;
    local_b8 = 0x3b9aca0000000064;
    local_b0 = 0;
    local_ac = 0x100;
    sqlite3_str_appendf(&local_c8,"%s %S",pcVar14,lVar1);
    if ((uVar12 & 0x500) == 0) {
      puVar10 = *(undefined8 **)(lVar6 + 0x20);
      if (((*(byte *)(*(long *)(param_2 + 0x28 + (ulong)bVar2 * 0x70) + 0x30) & 0x80) == 0) ||
         ((*(byte *)((long)puVar10 + 99) & 3) != 2)) {
        pcVar14 = "AUTOMATIC PARTIAL COVERING INDEX";
        if (((uVar12 & 0x20000) == 0) &&
           ((pcVar14 = "AUTOMATIC COVERING INDEX", (uVar12 & 0x4000) == 0 &&
            (pcVar14 = "COVERING INDEX %s", (uVar12 & 0x40) == 0)))) {
          pcVar14 = "INDEX %s";
        }
      }
      else {
        if (!bVar8) goto LAB_0043d440;
        pcVar14 = "PRIMARY KEY";
      }
      if (local_b0 + 7 < (uint)local_b8) {
        *(undefined4 *)(local_c0 + local_b0) = 0x49535520;
        *(undefined4 *)((long)(local_c0 + local_b0) + 3) = 0x20474e49;
        local_b0 = local_b0 + 7;
      }
      else {
        enlargeAndAppend(&local_c8," USING ",7);
      }
      sqlite3_str_appendf(&local_c8,pcVar14,*puVar10);
      uVar3 = *(ushort *)(lVar6 + 0x18);
      if ((uVar3 != 0) || ((*(byte *)(lVar6 + 0x28) & 0x30) != 0)) {
        lVar1 = *(long *)(lVar6 + 0x20);
        uVar4 = *(ushort *)(lVar6 + 0x2e);
        if (local_b0 + 2 < (uint)local_b8) {
          *(undefined2 *)(local_c0 + local_b0) = 0x2820;
          local_b0 = local_b0 + 2;
        }
        else {
          enlargeAndAppend(&local_c8,&DAT_004b7829,2);
        }
        uVar12 = (uint)uVar3;
        if (uVar3 != 0) {
          lVar13 = 0;
          do {
            sVar5 = *(short *)(*(long *)(lVar1 + 8) + lVar13 * 2);
            if (sVar5 == -2) {
              pcVar14 = "<expr>";
            }
            else if (sVar5 == -1) {
              pcVar14 = "rowid";
            }
            else {
              pcVar14 = *(char **)((long)sVar5 * 0x10 + *(long *)(*(long *)(lVar1 + 0x18) + 8));
            }
            if (lVar13 != 0) {
              if (local_b0 + 5 < (uint)local_b8) {
                *(undefined4 *)(local_c0 + local_b0) = 0x444e4120;
                *(undefined1 *)((long)(local_c0 + local_b0) + 4) = 0x20;
                local_b0 = local_b0 + 5;
              }
              else {
                enlargeAndAppend(&local_c8," AND ",5);
              }
            }
            pcVar15 = "ANY(%s)";
            if ((int)(uint)uVar4 <= (int)lVar13) {
              pcVar15 = "%s=?";
            }
            sqlite3_str_appendf(&local_c8,pcVar15,pcVar14);
            lVar13 = lVar13 + 1;
          } while ((int)lVar13 < (int)uVar12);
        }
        uVar9 = *(uint *)(lVar6 + 0x28);
        uVar16 = uVar12;
        if ((uVar9 & 0x20) != 0) {
          explainAppendTerm(&local_c8,lVar1,*(undefined2 *)(lVar6 + 0x1a),uVar12,uVar12,
                            &DAT_004b7166);
          uVar9 = *(uint *)(lVar6 + 0x28);
          uVar16 = 1;
        }
        if ((uVar9 & 0x10) != 0) {
          explainAppendTerm(&local_c8,lVar1,*(undefined2 *)(lVar6 + 0x1c),uVar12,uVar16,"<");
        }
        if (local_b0 + 1 < (uint)local_b8) {
          local_c0[local_b0] = 0x29;
          local_b0 = local_b0 + 1;
        }
        else {
          enlargeAndAppend(&local_c8,&DAT_004b83ba,1);
        }
      }
    }
    else {
      if (((uVar12 & 0x100) != 0) && ((uVar12 & 0xf) != 0)) goto LAB_0043d3fe;
      if ((uVar12 & 0x400) != 0) {
LAB_0043d6de:
        sqlite3_str_appendf(&local_c8," VIRTUAL TABLE INDEX %d:%s",*(undefined4 *)(lVar6 + 0x18),
                            *(undefined8 *)(lVar6 + 0x20));
      }
    }
  }
LAB_0043d440:
  puVar11 = local_c0;
  if (local_c0 != (undefined1 *)0x0) {
    local_c0[local_b0] = 0;
    if ((local_b8._4_4_ != 0) && ((local_ac & 0x400) == 0)) {
      puVar11 = (undefined1 *)strAccumFinishRealloc(&local_c8);
    }
  }
  sqlite3VdbeAddOp4(lVar7,0xb4,*(undefined4 *)(lVar7 + 0x98),*(undefined4 *)(param_1 + 0x23),0,
                    puVar11);
LAB_0043d309:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

