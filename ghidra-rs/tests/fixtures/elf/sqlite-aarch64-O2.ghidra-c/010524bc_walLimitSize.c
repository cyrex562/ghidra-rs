
void walLimitSize(long param_1,long param_2)

{
  ulong uVar1;
  long local_28;
  
  if (sqlite3Hooks_0 != (code *)0x0) {
    (*sqlite3Hooks_0)();
  }
  uVar1 = (**(code **)(**(long **)(param_1 + 0x10) + 0x30))(*(long **)(param_1 + 0x10),&local_28);
  if ((int)uVar1 == 0) {
    if (param_2 < local_28) {
      uVar1 = (**(code **)(**(long **)(param_1 + 0x10) + 0x20))(*(long **)(param_1 + 0x10),param_2);
    }
    else {
      uVar1 = 0;
    }
  }
  if (sqlite3Hooks_1 != (code *)0x0) {
    uVar1 = uVar1 & 0xffffffff;
    (*sqlite3Hooks_1)();
  }
  if ((int)uVar1 != 0) {
    sqlite3_log(uVar1,"cannot limit WAL size: %s",*(undefined8 *)(param_1 + 0x80));
  }
  return;
}

