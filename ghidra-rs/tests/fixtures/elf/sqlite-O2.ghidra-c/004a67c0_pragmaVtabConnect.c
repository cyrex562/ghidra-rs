
int pragmaVtabConnect(undefined8 param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4,
                     undefined8 *param_5,undefined8 *param_6)

{
  undefined *puVar1;
  byte bVar2;
  int iVar3;
  undefined1 (*pauVar4) [16];
  undefined8 uVar5;
  undefined **ppuVar6;
  int iVar7;
  long in_FS_OFFSET;
  char cVar8;
  undefined8 local_128;
  undefined1 *puStack_120;
  undefined8 local_118;
  uint local_110;
  ushort local_10c;
  undefined1 local_108 [200];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_10c = 0;
  local_118 = 200;
  local_110 = 0;
  local_128 = 0;
  puStack_120 = local_108;
  sqlite3_str_append(&local_128,"CREATE TABLE x",0xe);
  if (*(char *)((long)param_2 + 0xb) == '\0') {
    iVar7 = 1;
    sqlite3_str_appendf(&local_128,"(\"%s\"",*param_2);
  }
  else {
    iVar7 = 0;
    ppuVar6 = &pragCName + *(byte *)((long)param_2 + 10);
    uVar5 = 0x28;
    do {
      puVar1 = *ppuVar6;
      iVar7 = iVar7 + 1;
      ppuVar6 = ppuVar6 + 1;
      sqlite3_str_appendf(&local_128,"%c\"%s\"",uVar5,puVar1);
      uVar5 = 0x2c;
    } while (iVar7 < (int)(uint)*(byte *)((long)param_2 + 0xb));
  }
  bVar2 = *(byte *)((long)param_2 + 9);
  cVar8 = (bVar2 & 0x20) != 0;
  if ((bool)cVar8) {
    sqlite3_str_append(&local_128,",arg HIDDEN",0xb);
    bVar2 = *(byte *)((long)param_2 + 9);
  }
  if (0x3f < bVar2) {
    cVar8 = cVar8 + '\x01';
    sqlite3_str_append(&local_128,",schema HIDDEN",0xe);
  }
  if (local_110 + 1 < (uint)local_118) {
    puStack_120[local_110] = 0x29;
    local_110 = local_110 + 1;
  }
  else {
    enlargeAndAppend(&local_128,&DAT_004b83ba,1);
  }
  if (puStack_120 != (undefined1 *)0x0) {
    puStack_120[local_110] = 0;
    if ((local_118._4_4_ != 0) && ((local_10c & 0x400) == 0)) {
      strAccumFinishRealloc(&local_128);
    }
  }
  iVar3 = sqlite3_declare_vtab(param_1,local_108);
  if (iVar3 == 0) {
    iVar3 = sqlite3_initialize();
    if (iVar3 == 0) {
      pauVar4 = (undefined1 (*) [16])sqlite3Malloc(0x30);
      if (pauVar4 == (undefined1 (*) [16])0x0) {
        iVar3 = 7;
      }
      else {
        pauVar4[2] = (undefined1  [16])0x0;
        pauVar4[1] = (undefined1  [16])0x0;
        *(undefined8 **)pauVar4[2] = param_2;
        *(undefined8 *)(pauVar4[1] + 8) = param_1;
        pauVar4[2][9] = (char)iVar7;
        pauVar4[2][8] = cVar8;
        *pauVar4 = (undefined1  [16])0x0;
        iVar3 = 0;
      }
    }
    else {
      iVar3 = 7;
      pauVar4 = (undefined1 (*) [16])0x0;
    }
  }
  else {
    uVar5 = sqlite3_errmsg(param_1);
    uVar5 = sqlite3_mprintf(&DAT_004b7643,uVar5);
    *param_6 = uVar5;
    pauVar4 = (undefined1 (*) [16])0x0;
  }
  *param_5 = pauVar4;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

