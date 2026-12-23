
____u8 dbReallocFinish(long param_1,____const_u8 param_2,undefined8 param_3)

{
  int iVar1;
  ____u8 puVar2;
  usize len;
  undefined8 uVar3;
  
  if (*(char *)(param_1 + 99) != '\0') {
    return (____u8)0x0;
  }
  if ((param_2 < *(____const_u8 *)(param_1 + 0x1e0)) ||
     (*(____const_u8 *)(param_1 + 0x1e8) <= param_2)) {
    puVar2 = (____u8)sqlite3Realloc(param_2,param_3);
    if (puVar2 != (____u8)0x0) {
      return puVar2;
    }
    if ((*(char *)(param_1 + 99) != '\0') || (*(char *)(param_1 + 100) != '\0')) {
      return (____u8)0x0;
    }
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xdc)) {
      *(undefined4 *)(param_1 + 400) = 1;
    }
    *(undefined2 *)(param_1 + 0x19c) = 0;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    if (*(long *)(param_1 + 0x158) == 0) {
      return (____u8)0x0;
    }
    *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
    return (____u8)0x0;
  }
  puVar2 = (____u8)sqlite3DbMallocRawNN(param_1,param_3);
  if (puVar2 == (____u8)0x0) {
    return (____u8)0x0;
  }
  if (param_2 < *(____const_u8 *)(param_1 + 0x1d8)) {
    len = (usize)*(ushort *)(param_1 + 0x19e);
  }
  else {
    len = 0x80;
  }
  memcpyFast(puVar2,param_2,len);
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,param_2);
    return puVar2;
  }
  if (param_2 < *(____const_u8 *)(param_1 + 0x1e8)) {
    if (param_2 < *(____const_u8 *)(param_1 + 0x1d8)) {
      if (param_2 < *(____const_u8 *)(param_1 + 0x1e0)) goto LAB_0104b28c;
      uVar3 = *(undefined8 *)(param_1 + 0x1c0);
      *(____const_u8 *)(param_1 + 0x1c0) = param_2;
    }
    else {
      uVar3 = *(undefined8 *)(param_1 + 0x1d0);
      *(____const_u8 *)(param_1 + 0x1d0) = param_2;
    }
    *(undefined8 *)param_2 = uVar3;
  }
  else {
LAB_0104b28c:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_2);
  }
  return puVar2;
}

