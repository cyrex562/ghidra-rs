
int __thiscall FUN_004022b0(void *this,undefined4 param_1)

{
  int iVar1;
  undefined4 uVar2;
  int *piVar3;
  
  piVar3 = (int *)((int)this + 4);
  uVar2 = FUN_004021d0(param_1);
  _Construct_in_place<>(*piVar3,uVar2);
  FUN_00403ae0();
  iVar1 = *piVar3;
  *piVar3 = *piVar3 + 4;
  return iVar1;
}

