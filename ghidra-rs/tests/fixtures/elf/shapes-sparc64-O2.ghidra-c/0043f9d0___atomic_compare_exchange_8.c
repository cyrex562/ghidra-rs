
/* WARNING: Removing unreachable block (ram,0x0043f9d0) */
/* WARNING: Removing unreachable block (ram,0x0043fa04) */
/* WARNING: Removing unreachable block (ram,0x0043fa18) */

undefined8 __atomic_compare_exchange_8(longlong param_1,longlong *param_2,longlong param_3)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar3 = *param_2;
  lVar1 = segment(0x80);
  lVar2 = *(longlong *)(param_1 + lVar1);
  if (lVar3 == lVar2) {
    *(longlong *)(param_1 + lVar1) = param_3;
  }
  if (lVar2 == lVar3) {
    return 1;
  }
  *param_2 = lVar2;
  return 0;
}

