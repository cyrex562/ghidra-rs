
undefined8
FUN_01017e80(ulong param_1,ulong param_2,undefined8 param_3,ulong param_4,undefined8 param_5,
            ulong param_6)

{
  int *piVar1;
  ulong uVar2;
  ulong uVar4;
  undefined8 uVar3;
  int iVar5;
  ulong uVar6;
  byte in_xer_so;
  byte bVar7;
  
  if ((param_6 & 0xfff) == 0) {
    if (param_2 < 0x7fffffffffffffff) {
      uVar6 = 0xfffffffffffffff4;
      bVar7 = in_xer_so & 1;
      if ((param_4 & 0x10) != 0) {
        dummy();
        uVar6 = 0xffffffffffffffff;
      }
                    /* Unresolved local var: long r7@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r8@[???] */
      syscall(0);
      uVar2 = param_1;
      if ((bool)(bVar7 & 1)) {
        uVar2 = -param_1;
      }
      if ((param_4 & 0x20) == 0) {
        uVar6 = 0xffffffffffffffff;
      }
      uVar4 = uVar2;
      if ((param_1 | ~uVar2) == 0) {
        uVar4 = uVar6;
      }
      uVar3 = FUN_01013e78(uVar4,param_1 | ~uVar2,uVar6,param_4,param_5,param_6);
      return uVar3;
    }
    piVar1 = __errno_location();
    iVar5 = 0xc;
  }
  else {
    piVar1 = __errno_location();
    iVar5 = 0x16;
  }
  *piVar1 = iVar5;
  return 0xffffffffffffffff;
}

