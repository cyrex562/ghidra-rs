
/* WARNING: Removing unreachable block (ram,0x0027d334) */
/* WARNING: Removing unreachable block (ram,0x0027d350) */

longlong __moddi3(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong local_res7f7 [85];
  
  uVar1 = (longlong)param_1 >> 0x3f;
  __udivmoddi4((param_1 ^ uVar1) - uVar1,
               (param_2 ^ (longlong)param_2 >> 0x3f) - ((longlong)param_2 >> 0x3f),local_res7f7);
  return (local_res7f7[0] ^ uVar1) - uVar1;
}

