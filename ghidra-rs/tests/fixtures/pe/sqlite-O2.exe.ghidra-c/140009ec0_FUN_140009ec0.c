
uint FUN_140009ec0(longlong *param_1,longlong *param_2,double param_3,longlong *param_4)

{
  longlong *plVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_1 == (longlong *)0x0) {
    uVar3 = 0;
  }
  else {
    plVar1 = (longlong *)*param_1;
    if (plVar1 == (longlong *)0x0) {
      uVar3 = 0x15;
      FUN_140005f90(0x15,(undefined1 (*) [16])"API called with finalized prepared statement",param_3
                    ,param_4);
      FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,
                    0x14a39);
    }
    else {
      if (0 < param_1[0x18]) {
        param_2 = param_1;
        FUN_14000cd20(plVar1,(longlong)param_1);
      }
      if ((*(int *)((longlong)param_1 + 0x24) == 0x319c2973) ||
         (uVar2 = 0, *(int *)((longlong)param_1 + 0x24) == 0x2df20da3)) {
        uVar2 = FUN_14000ce70(param_1,param_2,(longlong)param_3,param_4);
      }
      FUN_1400302c0(param_1);
      if ((uVar2 != 0) || (uVar3 = 0, *(char *)((longlong)plVar1 + 99) != '\0')) {
        uVar3 = FUN_1400303b0(plVar1,uVar2);
      }
      FUN_14000c5e0(plVar1);
    }
  }
  return uVar3;
}

