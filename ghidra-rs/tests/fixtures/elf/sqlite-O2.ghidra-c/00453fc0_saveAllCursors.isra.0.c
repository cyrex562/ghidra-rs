
undefined8 saveAllCursors_isra_0(long param_1,int param_2,long param_3)

{
  undefined8 uVar1;
  
  do {
    if (param_1 == 0) {
LAB_00453fea:
      if (param_3 != 0) {
        *(byte *)(param_3 + 1) = *(byte *)(param_3 + 1) & 0xdf;
      }
      return 0;
    }
    if (param_3 != param_1) {
      if (param_2 == 0) {
LAB_00454000:
        uVar1 = saveCursorsOnList();
        return uVar1;
      }
      do {
        if (param_2 == *(int *)(param_1 + 0x50)) goto LAB_00454000;
        param_1 = *(long *)(param_1 + 0x28);
        if (param_1 == 0) goto LAB_00453fea;
      } while (param_3 != param_1);
    }
    param_1 = *(long *)(param_1 + 0x28);
  } while( true );
}

