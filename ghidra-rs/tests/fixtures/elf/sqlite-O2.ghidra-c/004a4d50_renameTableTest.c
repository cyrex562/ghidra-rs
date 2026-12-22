
void renameTableTest(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  undefined8 *puVar5;
  int iVar6;
  int iVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long *plVar11;
  bool bVar12;
  long in_FS_OFFSET;
  undefined8 local_238;
  undefined4 local_228;
  uint local_224;
  undefined1 *local_218;
  undefined1 local_210 [16];
  undefined1 local_200 [16];
  undefined1 local_1f0 [16];
  undefined1 local_1d8 [24];
  int local_1c0;
  int local_1a8;
  long local_a0;
  long local_90;
  long local_40;
  
  lVar2 = *param_3;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = *(long *)(*param_1 + 0x28);
  lVar8 = 0;
  if (lVar2 != 0) {
    if (((~*(ushort *)(lVar2 + 8) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      lVar8 = *(long *)(lVar2 + 0x10);
    }
    else if ((*(ushort *)(lVar2 + 8) & 1) == 0) {
      lVar8 = valueToText(lVar2,1);
    }
    else {
      lVar8 = 0;
    }
  }
  lVar2 = param_3[1];
  if (lVar2 == 0) {
LAB_004a4ff8:
    local_228 = sqlite3VdbeIntValue(param_3[4]);
    lVar2 = param_3[5];
    if (lVar2 == 0) {
      sqlite3VdbeIntValue(param_3[6]);
      local_238 = *(undefined8 *)(lVar3 + 0x1f0);
      goto LAB_004a4f4a;
    }
    lVar9 = 0;
    bVar12 = false;
    local_224 = *(uint *)(lVar3 + 0x30) & 0x4000000;
    uVar1 = *(ushort *)(lVar2 + 8);
joined_r0x004a5036:
    if (((~uVar1 & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      lVar10 = *(long *)(lVar2 + 0x10);
    }
    else if ((uVar1 & 1) == 0) {
      lVar10 = valueToText(lVar2,1);
    }
    else {
      lVar10 = 0;
    }
  }
  else {
    if (((~*(ushort *)(lVar2 + 8) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      lVar9 = *(long *)(lVar2 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar2 + 8) & 1) != 0) goto LAB_004a4ff8;
      lVar9 = valueToText(lVar2,1);
    }
    local_228 = sqlite3VdbeIntValue(param_3[4]);
    lVar2 = param_3[5];
    local_224 = *(uint *)(lVar3 + 0x30) & 0x4000000;
    bVar12 = lVar8 != 0 && lVar9 != 0;
    lVar10 = 0;
    if (lVar2 != 0) {
      uVar1 = *(ushort *)(lVar2 + 8);
      goto joined_r0x004a5036;
    }
  }
  iVar6 = sqlite3VdbeIntValue(param_3[6]);
  local_238 = *(undefined8 *)(lVar3 + 0x1f0);
  *(undefined8 *)(lVar3 + 0x1f0) = 0;
  if (!bVar12) goto LAB_004a4f4a;
  uVar4 = *(ulong *)(lVar3 + 0x30);
  if (iVar6 != 0) {
    *(ulong *)(lVar3 + 0x30) = uVar4 & 0xffffffff9fffffff;
  }
  iVar6 = renameParseSql(local_1d8,lVar8,lVar3,lVar9,local_228);
  *(ulong *)(lVar3 + 0x30) = *(ulong *)(lVar3 + 0x30) | (ulong)((uint)uVar4 & 0x60000000);
  if (iVar6 == 0) {
    if (local_224 == 0) {
      if ((local_a0 == 0) || (*(char *)(local_a0 + 0x3f) != '\x02')) {
        if (local_90 != 0) {
          local_1c0 = renameResolveTrigger(local_1d8);
          if (local_1c0 == 0) goto LAB_004a4ee7;
          goto LAB_004a4fb7;
        }
      }
      else {
        local_200 = (undefined1  [16])0x0;
        local_1f0 = (undefined1  [16])0x0;
        local_210 = (undefined1  [16])0x0;
        local_218 = local_1d8;
        sqlite3SelectPrep(local_1d8,*(undefined8 *)(local_a0 + 0x40),&local_218);
        if (local_1a8 != 0) {
LAB_004a4fb7:
          if (local_1c0 != 0) goto LAB_004a4fc0;
        }
      }
    }
    else if (local_90 != 0) {
LAB_004a4ee7:
      lVar2 = *(long *)(local_90 + 0x30);
      if (lVar2 == 0) {
        iVar6 = -0x8000;
      }
      else {
        iVar6 = 0;
        if (lVar2 != *(long *)(*(long *)(lVar3 + 0x20) + 0x18)) {
          iVar6 = 0;
          plVar11 = (long *)(*(long *)(lVar3 + 0x20) + 0x38);
          do {
            iVar6 = iVar6 + 1;
            lVar9 = *plVar11;
            plVar11 = plVar11 + 4;
          } while (lVar2 != lVar9);
        }
      }
      iVar7 = sqlite3FindDbName(lVar3,lVar8);
      if (iVar7 == iVar6) {
        puVar5 = (undefined8 *)*param_1;
        if ((*(byte *)((long)puVar5 + 9) & 0x24) == 0) {
          *puVar5 = 1;
          *(undefined2 *)(puVar5 + 1) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(puVar5,1);
        }
      }
    }
  }
  else {
LAB_004a4fc0:
    if (lVar10 != 0) {
      renameColumnParseError(param_1,lVar10,param_3[2],param_3[3],local_1d8);
      renameParseCleanup(local_1d8);
      goto LAB_004a4f4a;
    }
  }
  renameParseCleanup(local_1d8);
LAB_004a4f4a:
  *(undefined8 *)(lVar3 + 0x1f0) = local_238;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

