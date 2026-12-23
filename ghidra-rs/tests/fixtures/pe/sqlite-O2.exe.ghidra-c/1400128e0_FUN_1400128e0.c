
uint FUN_1400128e0(uint *param_1,double *param_2,undefined8 param_3,longlong *param_4)

{
  longlong *plVar1;
  uint uVar2;
  int iVar3;
  undefined *puVar4;
  longlong *local_28;
  
  if (param_1 == (uint *)0x0) {
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x175a6
                 );
    return 0x15;
  }
  plVar1 = *(longlong **)(param_1 + 8);
  if (*(longlong *)(param_1 + 6) == 0) {
    uVar2 = 4;
  }
  else {
    *(undefined4 *)(*(longlong *)(param_1 + 6) + 0x38) = 0;
    uVar2 = FUN_140012230(param_1,param_2,&local_28,param_4);
    if (uVar2 == 0) {
      uVar2 = 0;
      if (*(char *)((longlong)plVar1 + 99) == '\0') {
        return 0;
      }
    }
    else {
      puVar4 = &DAT_1400fd3c2;
      if (local_28 == (longlong *)0x0) {
        puVar4 = (undefined *)0x0;
      }
      FUN_14000a390(plVar1,uVar2,(longlong)puVar4);
      if (local_28 != (longlong *)0x0) {
        if (plVar1 != (longlong *)0x0) {
          if (plVar1[0x60] != 0) {
            FUN_14001cf80((longlong)plVar1,(ulonglong)local_28);
            goto LAB_1400129f9;
          }
          if (local_28 < (longlong *)plVar1[0x3e]) {
            if ((longlong *)plVar1[0x3c] <= local_28) {
              *local_28 = plVar1[0x3b];
              plVar1[0x3b] = (longlong)local_28;
              goto LAB_1400129f9;
            }
            if ((longlong *)plVar1[0x3d] <= local_28) {
              *local_28 = plVar1[0x39];
              plVar1[0x39] = (longlong)local_28;
              goto LAB_1400129f9;
            }
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(local_28);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(local_28);
      }
    }
  }
LAB_1400129f9:
  uVar2 = FUN_1400303b0(plVar1,uVar2);
  return uVar2;
}

