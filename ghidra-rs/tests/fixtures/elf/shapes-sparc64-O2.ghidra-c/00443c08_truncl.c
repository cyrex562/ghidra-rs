
/* WARNING: Removing unreachable block (ram,0x00443cd4) */
/* WARNING: Removing unreachable block (ram,0x00443c08) */
/* WARNING: Removing unreachable block (ram,0x00443c7c) */

ulonglong truncl(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 local_res77f;
  undefined8 local_res787;
  ulonglong local_res78f;
  ulonglong local_res797;
  undefined1 local_res79f [8];
  undefined8 local_res7a7;
  undefined1 local_res7af [32];
  ulonglong local_res7cf [2];
  undefined1 local_res7df [708];
  
  uVar3 = param_1 >> 0x30 & 0xffffffff00007fff;
  *(ulonglong *)((ulonglong)local_res7cf | 8) = param_2;
  if ((uint)uVar3 < 0x406f) {
    uVar5 = *(ulonglong *)((ulonglong)local_res7cf | 8);
    uVar4 = uVar3 + 0xffffc011;
    if ((uint)uVar3 < 0x3fff) {
      uVar4 = 1;
    }
    uVar1 = 0xffffffffffffffff;
    uVar2 = 0xffffffffffffffff;
    local_res7cf[0] = param_1;
    __lshrti3(0xffffffffffffffff,0xffffffffffffffff,uVar4 & 0xffffffff);
    if ((uVar2 & uVar5) == 0 && (uVar1 & param_1) == 0) {
      return uVar3;
    }
    local_res77f = 0x4077000000000000;
    local_res787 = 0;
    local_res78f = param_1;
    local_res797 = param_2;
    _Qp_add(local_res79f,&local_res78f,&local_res77f);
    *(undefined8 *)((ulonglong)local_res7df | 8) = local_res7a7;
    *(ulonglong *)((ulonglong)local_res7af | 8) = uVar5 & ~uVar2;
    uVar3 = param_1 & ~uVar1;
  }
  return uVar3;
}

