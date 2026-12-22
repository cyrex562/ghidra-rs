
/* WARNING: Removing unreachable block (ram,0x0025bf44) */
/* WARNING: Removing unreachable block (ram,0x0025be84) */
/* WARNING: Removing unreachable block (ram,0x0025bedc) */
/* WARNING: Removing unreachable block (ram,0x0025beb4) */

undefined8 *
__fmaxx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,longlong param_4)

{
  ushort uVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined8 local_res7df;
  ushort local_res7e7;
  ushort local_res7f7;
  undefined8 in_stack_000008c7;
  undefined1 uStack00000000000008d3;
  
  uVar1 = *(ushort *)((ulonglong)&uStack00000000000008d3 | 2);
  local_res7ef = in_stack_000008c7;
  uVar4 = param_3;
  local_res7df = param_3;
  local_res7e7 = (ushort)param_4;
  local_res7f7 = uVar1;
  __lexf2(param_3,param_4);
  if ((int)uVar4 == 0) {
    __lexf2(in_stack_000008c7,uVar1);
    if ((int)in_stack_000008c7 == 0) {
      iVar2 = (int)(param_4 << 0x10) >> 0x10;
      if (-1 < (short)(uVar1 ^ (ushort)param_4)) {
        __lexf2(param_3,param_4);
        iVar2 = (int)param_3;
      }
      puVar3 = &local_res7df;
      if (iVar2 < 0) {
        puVar3 = &local_res7ef;
      }
    }
    else {
      puVar3 = &local_res7df;
    }
  }
  else {
    puVar3 = &local_res7ef;
  }
  uVar4 = *puVar3;
  *(undefined2 *)(param_2 + 1) = *(undefined2 *)(puVar3 + 1);
  *param_2 = uVar4;
  return param_2;
}

