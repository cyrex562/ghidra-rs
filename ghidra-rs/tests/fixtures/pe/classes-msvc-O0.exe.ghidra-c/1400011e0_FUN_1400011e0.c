
int FUN_1400011e0(int param_1)

{
  undefined1 auVar1 [16];
  size_t sVar2;
  void *_Memory;
  int local_38;
  int local_34;
  int local_30;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = (longlong)param_1;
  sVar2 = SUB168(ZEXT816(4) * auVar1,0);
  if (SUB168(ZEXT816(4) * auVar1,8) != 0) {
    sVar2 = 0xffffffffffffffff;
  }
  _Memory = (void *)thunk_FUN_140005160(sVar2);
  for (local_38 = 0; local_38 < param_1; local_38 = local_38 + 1) {
    *(int *)((longlong)_Memory + (longlong)local_38 * 4) = local_38 * local_38;
  }
  local_30 = 0;
  for (local_34 = 0; local_34 < param_1; local_34 = local_34 + 1) {
    local_30 = local_30 + *(int *)((longlong)_Memory + (longlong)local_34 * 4);
  }
  free(_Memory);
  return local_30;
}

