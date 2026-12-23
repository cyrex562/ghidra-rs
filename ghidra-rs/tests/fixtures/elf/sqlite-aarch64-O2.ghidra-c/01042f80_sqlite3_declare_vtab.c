
undefined4 sqlite3_declare_vtab(long param_1,undefined8 param_2)

{
  char *pcVar1;
  uint uVar2;
  uint uVar3;
  undefined1 uVar4;
  undefined2 uVar5;
  long lVar6;
  undefined8 *puVar7;
  bool bVar8;
  int iVar9;
  undefined4 uVar10;
  undefined8 uVar11;
  long lVar12;
  long *plVar13;
  long *plVar14;
  long lVar15;
  long local_1e8 [33];
  uint5 local_e0;
  undefined3 uStack_db;
  undefined8 uStack_d8;
  undefined8 uStack_d0;
  undefined8 uStack_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  long local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined8 uStack_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined8 *local_58;
  
  plVar14 = *(long **)(param_1 + 0x230);
  local_58 = (undefined8 *)0x0;
  if ((plVar14 == (long *)0x0) || ((int)plVar14[3] != 0)) {
    *(undefined4 *)(param_1 + 0x50) = 0x15;
    sqlite3ErrorFinish(param_1,0x15);
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x23770,&DAT_01004379);
    return 0x15;
  }
  lVar15 = plVar14[1];
  uVar4 = *(undefined1 *)(param_1 + 0xc5);
  local_60 = 0;
  uStack_d8 = 0;
  uStack_c8 = 0;
  uStack_d0 = 0;
  uStack_b8 = 0;
  local_c0 = 0;
  uStack_a8 = 0;
  local_b0 = 0;
  uStack_98 = 0;
  local_a0 = 0;
  uStack_88 = 0;
  uStack_90 = 0;
  uStack_78 = 0;
  local_80 = 0;
  uStack_68 = 0;
  uStack_70 = 0;
  local_1e8[0x20] = 0;
  local_1e8[0x1f] = 0;
  local_1e8[0x1e] = 0;
  local_1e8[0x1d] = 0;
  local_1e8[0x1c] = 0;
  local_1e8[0x1b] = 0;
  local_1e8[0x1a] = 0;
  local_1e8[0x19] = 0;
  local_1e8[0x18] = 0;
  local_1e8[0x16] = 0;
  local_1e8[0x15] = 0;
  local_1e8[0x14] = 0;
  local_1e8[0x13] = 0;
  local_1e8[0x12] = 0;
  local_1e8[0x11] = 0;
  local_1e8[2] = 0;
  local_1e8[1] = 0;
  local_1e8[4] = 0;
  local_1e8[3] = 0;
  local_1e8[6] = 0;
  local_1e8[5] = 0;
  local_1e8[8] = 0;
  local_1e8[7] = 0;
  local_1e8[10] = 0;
  local_1e8[9] = 0;
  local_1e8[0xc] = 0;
  local_1e8[0xb] = 0;
  local_1e8[0xe] = 0;
  local_1e8[0xd] = 0;
  local_1e8[0x10] = 0;
  local_1e8[0xf] = 0;
  _local_e0 = 0x100000000;
  *(undefined1 *)(param_1 + 0xc5) = 0;
  local_1e8[0x17] = 1;
  local_1e8[0] = param_1;
  iVar9 = sqlite3RunParser(local_1e8,param_2,&local_58);
  puVar7 = local_58;
  lVar6 = local_b0;
  if ((((iVar9 == 0) && (local_b0 != 0)) && (*(char *)(param_1 + 99) == '\0')) &&
     (*(char *)(local_b0 + 0x3f) == '\0')) {
    if (*(long *)(lVar15 + 8) == 0) {
      *(undefined8 *)(lVar15 + 8) = *(undefined8 *)(local_b0 + 8);
      if (*(long *)(local_b0 + 0x50) != 0) {
        exprListDeleteNN(param_1);
      }
      uVar2 = *(uint *)(lVar6 + 0x30);
      uVar5 = *(undefined2 *)(lVar6 + 0x36);
      uVar3 = *(uint *)(lVar15 + 0x30);
      *(undefined8 *)(lVar6 + 8) = 0;
      *(undefined2 *)(lVar15 + 0x36) = uVar5;
      *(undefined2 *)(lVar15 + 0x38) = uVar5;
      *(uint *)(lVar15 + 0x30) = uVar3 | uVar2 & 0x280;
      *(undefined2 *)(lVar6 + 0x36) = 0;
      if ((*(char *)(lVar6 + 0x30) < '\0') && (*(long *)(**(long **)(*plVar14 + 8) + 0x68) != 0)) {
        plVar13 = (long *)(lVar6 + 0x10);
        do {
          lVar12 = *plVar13;
          plVar13 = (long *)(lVar12 + 0x28);
        } while ((*(ushort *)(lVar12 + 99) & 3) != 2);
        bVar8 = *(short *)(lVar12 + 0x5e) != 1;
      }
      else {
        bVar8 = false;
      }
      lVar12 = *(long *)(lVar6 + 0x10);
      if (lVar12 != 0) {
        *(long *)(lVar15 + 0x10) = lVar12;
        *(undefined8 *)(lVar6 + 0x10) = 0;
        *(long *)(lVar12 + 0x18) = lVar15;
      }
    }
    else {
      bVar8 = false;
    }
    *(undefined4 *)(plVar14 + 3) = 1;
  }
  else {
    bVar8 = true;
    pcVar1 = (char *)0x0;
    if (local_58 != (undefined8 *)0x0) {
      pcVar1 = "%s";
    }
    sqlite3ErrorWithMsg(param_1,1,pcVar1,local_58);
    if (puVar7 != (undefined8 *)0x0) {
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (puVar7 < *(undefined8 **)(param_1 + 0x1e8)) {
          if (*(undefined8 **)(param_1 + 0x1d8) <= puVar7) {
            uVar11 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar7;
            *puVar7 = uVar11;
            goto LAB_0104323c;
          }
          if (*(undefined8 **)(param_1 + 0x1e0) <= puVar7) {
            uVar11 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar7;
            *puVar7 = uVar11;
            goto LAB_0104323c;
          }
        }
        if (sqlite3Config != 0) {
          iVar9 = (*DAT_01118580)(puVar7);
          sqlite3Stat = sqlite3Stat - iVar9;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar7);
      }
      else {
        measureAllocationSize(param_1,puVar7);
      }
    }
  }
LAB_0104323c:
  lVar6 = local_1e8[2];
  local_e0 = (uint5)(uint)local_e0;
  if (local_1e8[2] != 0) {
    if ((*(int *)(local_1e8[2] + 0x24) == 0x319c2973) ||
       (*(int *)(local_1e8[2] + 0x24) == 0x2df20da3)) {
      sqlite3VdbeReset(local_1e8[2]);
    }
    sqlite3VdbeDelete(lVar6);
  }
  if ((local_b0 != 0) &&
     ((*(long *)(param_1 + 0x2f8) != 0 ||
      (iVar9 = *(int *)(local_b0 + 0x2c) + -1, *(int *)(local_b0 + 0x2c) = iVar9, iVar9 == 0)))) {
    deleteTable(param_1);
  }
  sqlite3ParserReset(local_1e8);
  *(undefined1 *)(param_1 + 0xc5) = uVar4;
  if ((bVar8 == false) && (*(char *)(param_1 + 99) == '\0')) {
    uVar10 = 0;
  }
  else {
    uVar10 = apiHandleError(param_1,bVar8);
  }
  return uVar10;
}

