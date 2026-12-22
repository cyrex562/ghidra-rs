
undefined8 analysisLoader(undefined8 *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  undefined2 uVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  long lVar6;
  undefined2 *puVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long in_FS_OFFSET;
  undefined1 local_98 [92];
  undefined2 local_3c;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (((param_3 == (long *)0x0) || (lVar9 = *param_3, lVar9 == 0)) ||
     (lVar3 = param_3[2], lVar3 == 0)) goto LAB_004242c0;
  uVar4 = param_1[1];
  uVar5 = *param_1;
  lVar8 = sqlite3FindTable();
  if (lVar8 == 0) goto LAB_004242c0;
  lVar6 = param_3[1];
  if (lVar6 != 0) {
    lVar10 = 0;
    do {
      bVar1 = *(byte *)(lVar9 + lVar10);
      if (bVar1 == *(byte *)(lVar6 + lVar10)) {
        if (bVar1 == 0) goto code_r0x00424242;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar6 + lVar10)]) {
        lVar9 = sqlite3FindIndex(uVar5,lVar6,uVar4);
        if (lVar9 != 0) goto LAB_00424279;
        break;
      }
      lVar10 = lVar10 + 1;
    } while( true );
  }
  goto LAB_00424320;
LAB_00424279:
  *(byte *)(lVar9 + 99) = *(byte *)(lVar9 + 99) & 0xfb;
  puVar7 = *(undefined2 **)(lVar9 + 0x10);
  decodeIntArray_constprop_0(lVar3,*(ushort *)(lVar9 + 0x5e) + 1,puVar7,lVar9);
  *(byte *)(lVar9 + 99) = *(byte *)(lVar9 + 99) | 0x80;
  if (*(long *)(lVar9 + 0x48) == 0) {
    uVar2 = *puVar7;
    *(uint *)(lVar8 + 0x30) = *(uint *)(lVar8 + 0x30) | 0x10;
    *(undefined2 *)(lVar8 + 0x3a) = uVar2;
  }
  goto LAB_004242c0;
code_r0x00424242:
  for (lVar9 = *(long *)(lVar8 + 0x10); lVar9 != 0; lVar9 = *(long *)(lVar9 + 0x28)) {
    if ((*(byte *)(lVar9 + 99) & 3) == 2) goto LAB_00424279;
  }
LAB_00424320:
  local_3c = *(undefined2 *)(lVar8 + 0x3c);
  decodeIntArray_constprop_0(lVar3,1,lVar8 + 0x3a,local_98);
  *(uint *)(lVar8 + 0x30) = *(uint *)(lVar8 + 0x30) | 0x10;
  *(undefined2 *)(lVar8 + 0x3c) = local_3c;
LAB_004242c0:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}

