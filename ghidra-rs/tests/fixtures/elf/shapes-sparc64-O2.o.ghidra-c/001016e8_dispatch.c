
/* WARNING: Removing unreachable block (ram,0x001016e8) */

longlong dispatch(uint param_1,int param_2,int param_3)

{
  int iVar2;
  longlong lVar1;
  
  iVar2 = 0;
  if (param_1 < 3) {
    lVar1 = (longlong)param_2;
    (**(code **)((ulonglong)param_1 * 8 + 0x4000000237000000))(lVar1,(longlong)param_3);
    iVar2 = (int)lVar1;
  }
  return (longlong)iVar2;
}

