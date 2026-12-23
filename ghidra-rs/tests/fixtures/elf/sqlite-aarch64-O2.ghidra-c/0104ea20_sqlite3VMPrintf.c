
undefined1 * sqlite3VMPrintf(long param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  long local_88;
  undefined1 *local_80;
  undefined4 local_78;
  int local_74;
  uint local_70;
  undefined2 local_6c;
  undefined1 auStack_66 [70];
  
  local_80 = auStack_66;
  uStack_a8 = param_3[1];
  local_b0 = *param_3;
  uStack_98 = param_3[3];
  uStack_a0 = param_3[2];
  local_74 = *(int *)(param_1 + 0x88);
  local_78 = 0x46;
  local_70 = 0;
  local_6c = 0x100;
  local_88 = param_1;
  sqlite3_str_vappendf(&local_88,param_2,&local_b0);
  if (((local_80 != (undefined1 *)0x0) && (local_80[local_70] = 0, local_74 != 0)) &&
     ((local_6c._1_1_ >> 2 & 1) == 0)) {
    local_80 = (undefined1 *)strAccumFinishRealloc(&local_88);
  }
  if ((((char)local_6c == '\a') && (*(char *)(param_1 + 99) == '\0')) &&
     (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xdc)) {
      *(undefined4 *)(param_1 + 400) = 1;
    }
    *(undefined2 *)(param_1 + 0x19c) = 0;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    if (*(long *)(param_1 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
    }
  }
  return local_80;
}

