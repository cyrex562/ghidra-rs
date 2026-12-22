
/* WARNING: Removing unreachable block (ram,0x0045ecd0) */
/* WARNING: Removing unreachable block (ram,0x0045ec14) */
/* WARNING: Removing unreachable block (ram,0x0045ec6c) */
/* WARNING: Removing unreachable block (ram,0x0045ec3c) */

ulonglong fmaxf128(ulonglong param_1,undefined8 param_2,ulonglong param_3,undefined8 param_4,
                  ulonglong param_5)

{
  undefined1 *puVar1;
  ulonglong *puVar2;
  ulonglong local_res77f;
  undefined8 local_res787;
  ulonglong local_res78f;
  undefined8 local_res797;
  ulonglong local_res79f;
  ulonglong local_res7af [2];
  ulonglong local_res7bf;
  undefined8 local_res7c7;
  ulonglong local_res7cf;
  undefined8 local_res7d7;
  ulonglong local_res7df;
  undefined8 local_res7e7;
  undefined1 local_res7ef;
  
  puVar1 = &local_res7ef;
  local_res7df = param_1;
  local_res7e7 = param_2;
  _local_res7ef = param_1;
  _Qp_cmp(puVar1,&local_res7df);
  if ((int)puVar1 == 3) {
    return param_5;
  }
  puVar2 = &local_res7cf;
  local_res7bf = param_3;
  local_res7c7 = param_4;
  local_res7cf = param_3;
  local_res7d7 = param_4;
  _Qp_cmp(puVar2,&local_res7bf);
  if ((int)puVar2 != 3) {
    *(undefined8 *)((ulonglong)local_res7af | 8) = param_2;
    param_5 = param_1;
    if ((longlong)(param_3 ^ param_1) < 0) {
      if (-1 < (longlong)param_1) {
        return param_1;
      }
    }
    else {
      local_res77f = param_3;
      local_res787 = param_4;
      local_res78f = param_1;
      local_res797 = param_2;
      local_res79f = param_3;
      local_res7af[0] = param_1;
      _Qp_flt(&local_res78f,&local_res77f);
    }
  }
  return param_5;
}

