
/* WARNING: Removing unreachable block (ram,0x00481ae8) */

longlong dispatch(uint param_1,int param_2,int param_3)

{
  int iVar2;
  longlong lVar1;
  
  iVar2 = 0;
  if (param_1 < 3) {
    lVar1 = (longlong)param_2;
    (*(code *)(&op_table)[param_1])(lVar1,(longlong)param_3);
    iVar2 = (int)lVar1;
  }
  return (longlong)iVar2;
}

