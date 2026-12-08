
int __cdecl FUN_00401270(uint param_1)

{
  size_t sVar1;
  void *_Memory;
  int local_14;
  int local_c;
  int local_8;
  
  sVar1 = (size_t)((ulonglong)param_1 * 4);
  if ((int)((ulonglong)param_1 * 4 >> 0x20) != 0) {
    sVar1 = 0xffffffff;
  }
  _Memory = (void *)FUN_00404610(sVar1);
  for (local_8 = 0; local_8 < (int)param_1; local_8 = local_8 + 1) {
    *(int *)((int)_Memory + local_8 * 4) = local_8 * local_8;
  }
  local_14 = 0;
  for (local_c = 0; local_c < (int)param_1; local_c = local_c + 1) {
    local_14 = local_14 + *(int *)((int)_Memory + local_c * 4);
  }
  free(_Memory);
  return local_14;
}

