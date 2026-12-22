
/* WARNING: Removing unreachable block (ram,0x0027ba04) */
/* WARNING: Removing unreachable block (ram,0x0027bac8) */

ulonglong __extendxftf2(ulonglong param_1,ulonglong param_2)

{
  int iVar1;
  longlong lVar2;
  ulonglong uVar3;
  undefined1 local_res7ef;
  
  iVar1 = (int)(param_2 & 0xffffffff00007fff);
  if (iVar1 == 0) {
    uVar3 = 0;
    lVar2 = 0;
    if (param_1 == 0) goto LAB_0027baa0;
  }
  if (iVar1 == 0x7fff) {
    lVar2 = param_1 << 0x31;
    uVar3 = param_1 >> 0xf | 0x7fff000000000000;
  }
  else if ((longlong)param_1 < 0) {
    lVar2 = param_1 << 0x31;
    uVar3 = (param_2 & 0xffffffff00007fff) << 0x30 | (param_1 & 0x7fffffffffff8000) >> 0xf;
  }
  else {
    lVar2 = param_1 << 0x31;
    uVar3 = param_1 >> 0xf;
  }
LAB_0027baa0:
  *(longlong *)((ulonglong)&local_res7ef | 8) = lVar2;
  return uVar3 | (param_2 & 0x8000) << 0x30;
}

