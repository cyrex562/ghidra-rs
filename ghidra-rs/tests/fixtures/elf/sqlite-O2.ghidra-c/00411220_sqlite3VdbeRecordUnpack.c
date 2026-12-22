
void sqlite3VdbeRecordUnpack(long param_1,uint param_2,byte *param_3,long param_4)

{
  undefined8 uVar1;
  byte bVar2;
  int iVar3;
  long lVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ushort uVar9;
  long in_FS_OFFSET;
  uint local_54;
  uint local_48;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = *(long *)(param_4 + 8);
  *(undefined1 *)(param_4 + 0x12) = 0;
  if ((char)*param_3 < '\0') {
    bVar2 = sqlite3GetVarint32(param_3,&local_48);
    uVar7 = (uint)bVar2;
    local_54 = local_48;
  }
  else {
    uVar7 = 1;
    local_54 = (uint)*param_3;
  }
  if ((param_2 < local_54) || (local_54 <= uVar7)) {
    uVar9 = 0;
  }
  else {
    uVar9 = 0;
    uVar8 = local_54;
    while( true ) {
      bVar2 = param_3[uVar7];
      if ((char)bVar2 < '\0') {
        bVar2 = sqlite3GetVarint32(param_3 + uVar7,&local_44);
        uVar6 = (uint)bVar2;
        uVar5 = local_44;
      }
      else {
        uVar5 = (uint)bVar2;
        uVar6 = 1;
      }
      uVar9 = uVar9 + 1;
      *(undefined1 *)(lVar4 + 10) = *(undefined1 *)(param_1 + 4);
      uVar1 = *(undefined8 *)(param_1 + 0x10);
      *(undefined4 *)(lVar4 + 0x20) = 0;
      *(undefined8 *)(lVar4 + 0x28) = uVar1;
      *(undefined8 *)(lVar4 + 0x10) = 0;
      iVar3 = sqlite3VdbeSerialGet(param_3 + uVar8,uVar5,lVar4);
      uVar8 = uVar8 + iVar3;
      if ((*(ushort *)(param_4 + 0x10) <= uVar9) || (uVar7 = uVar7 + uVar6, local_54 <= uVar7))
      break;
      if (param_2 < uVar8) goto LAB_00411360;
      lVar4 = lVar4 + 0x38;
    }
    if (uVar8 <= param_2) goto LAB_0041132f;
LAB_00411360:
    if ((*(byte *)(lVar4 + 9) & 0x24) == 0) {
      *(undefined2 *)(lVar4 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(lVar4);
    }
  }
LAB_0041132f:
  *(ushort *)(param_4 + 0x10) = uVar9;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

