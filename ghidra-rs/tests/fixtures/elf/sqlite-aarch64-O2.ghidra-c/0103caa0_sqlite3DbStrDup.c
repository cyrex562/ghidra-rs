
____u8 sqlite3DbStrDup(long param_1,c_char *param_2)

{
  usize uVar1;
  ____u8 puVar2;
  
  if (param_2 != (c_char *)0x0) {
    uVar1 = strlen(param_2);
    if (param_1 == 0) {
      puVar2 = (____u8)sqlite3Malloc(uVar1 + 1);
    }
    else {
      puVar2 = (____u8)sqlite3DbMallocRawNN(param_1,uVar1 + 1);
    }
    if (puVar2 != (____u8)0x0) {
      puVar2 = memcpyFast(puVar2,param_2,uVar1 + 1);
      return puVar2;
    }
  }
  return (____u8)0x0;
}

