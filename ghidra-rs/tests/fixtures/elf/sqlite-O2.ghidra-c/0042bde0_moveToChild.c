
undefined8 moveToChild(long param_1,undefined8 param_2)

{
  char cVar1;
  undefined8 uVar2;
  
  cVar1 = *(char *)(param_1 + 0x54);
  if (cVar1 < '\x13') {
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xf9;
    *(undefined2 *)(param_1 + 0x46) = 0;
    uVar2 = *(undefined8 *)(param_1 + 0x20);
    *(undefined2 *)(param_1 + 0x58 + (long)cVar1 * 2) = *(undefined2 *)(param_1 + 0x56);
    *(undefined8 *)(param_1 + 0x90 + (long)cVar1 * 8) = *(undefined8 *)(param_1 + 0x88);
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar1 + '\x01';
    uVar2 = getAndInitPage(uVar2,param_2,param_1 + 0x88,param_1,*(undefined1 *)(param_1 + 2));
    return uVar2;
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

