
undefined8 sqlite3_soft_heap_limit64(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    uVar2 = mem0._8_8_;
    if (-1 < param_1) {
      if ((0 < (long)mem0._16_8_) && ((param_1 == 0 || ((long)mem0._16_8_ < param_1)))) {
        param_1 = mem0._16_8_;
      }
      mem0._24_4_ = ZEXT14(param_1 != 0 && param_1 <= sqlite3Stat);
      mem0._8_8_ = param_1;
    }
  }
  else {
    uVar2 = 0xffffffffffffffff;
  }
  return uVar2;
}

