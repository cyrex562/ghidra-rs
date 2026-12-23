
void FUN_140045950(longlong *param_1,longlong *param_2,ushort param_3)

{
  longlong lVar1;
  
  do {
    FUN_140032c20(param_1);
  } while ((*(byte *)((longlong)param_1 + 9) & 0x24) != 0);
  param_1[2] = param_2[2];
  lVar1 = param_2[1];
  *param_1 = *param_2;
  param_1[1] = lVar1;
  if ((*(byte *)((longlong)param_2 + 9) & 8) == 0) {
    *(ushort *)(param_1 + 1) = (ushort)param_1[1] & 0xe3ff | param_3;
  }
  return;
}

