
undefined8 sqlite3_hard_heap_limit64(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 != 0) {
    return 0xffffffffffffffff;
  }
  uVar2 = mem0._16_8_;
  if (-1 < param_1) {
    mem0._16_8_ = param_1;
    if ((mem0._8_8_ == 0) || (param_1 < (long)mem0._8_8_)) {
      mem0._8_8_ = param_1;
    }
  }
  return uVar2;
}

