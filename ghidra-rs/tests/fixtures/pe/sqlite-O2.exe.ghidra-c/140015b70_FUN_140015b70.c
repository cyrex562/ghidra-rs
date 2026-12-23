
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined8 FUN_140015b70(longlong *param_1,int param_2,undefined1 param_3)

{
  longlong *plVar1;
  undefined8 uVar2;
  
  plVar1 = (longlong *)param_1[0x47];
  if (plVar1 == (longlong *)0x0) {
    uVar2 = 0x23959;
  }
  else {
    if (param_2 == 3) {
      *(undefined1 *)(*plVar1 + 0x1d) = 2;
      return 0;
    }
    if (param_2 == 2) {
      *(undefined1 *)(*plVar1 + 0x1d) = 0;
      return 0;
    }
    if (param_2 == 1) {
      *(undefined1 *)(*plVar1 + 0x1c) = param_3;
      return 0;
    }
    uVar2 = 0x2396b;
  }
  FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,uVar2);
  *(undefined4 *)(param_1 + 10) = 0x15;
  FUN_140020a40(param_1,0x15);
  return 0x15;
}

