
void FUN_140028b40(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  
  if (param_1[8] == 0) {
    return;
  }
  puVar3 = (undefined8 *)*param_1;
  do {
    do {
      puVar4 = puVar3;
      if (puVar4 == (undefined8 *)0x0) {
        if (param_2 == 0) {
          if (*(int *)(param_1 + 3) == 0) {
            param_2 = 0;
          }
          else {
            param_2 = 0;
            puVar3 = (undefined8 *)(*DAT_14011cb08)(param_1[8],1,0);
            if (puVar3 != (undefined8 *)0x0) {
              FUN_1400d1de0((undefined1 (*) [16])*puVar3,0,
                            (longlong)*(int *)((longlong)param_1 + 0x24));
              param_2 = 1;
            }
          }
        }
                    /* WARNING: Could not recover jumptable at 0x000140028bfd. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_14011cb20)(param_1[8],param_2 + 1);
        return;
      }
      puVar3 = (undefined8 *)puVar4[7];
    } while (*(uint *)(puVar4 + 6) <= param_2);
    plVar1 = (longlong *)puVar4[3];
    lVar2 = puVar4[8];
    if ((undefined8 *)plVar1[2] == puVar4) {
      plVar1[2] = lVar2;
      if (puVar3 == (undefined8 *)0x0) goto LAB_140028b9b;
LAB_140028b84:
      puVar3[8] = lVar2;
      if (lVar2 == 0) {
        *plVar1 = (longlong)puVar3;
      }
      else {
LAB_140028ba4:
        *(undefined8 **)(lVar2 + 0x38) = puVar3;
      }
    }
    else {
      if (puVar3 != (undefined8 *)0x0) goto LAB_140028b84;
LAB_140028b9b:
      plVar1[1] = lVar2;
      if (lVar2 != 0) goto LAB_140028ba4;
      *plVar1 = 0;
      *(undefined1 *)((longlong)plVar1 + 0x2d) = 2;
    }
    *(ushort *)((longlong)puVar4 + 0x34) =
         (ushort)*(undefined4 *)((longlong)puVar4 + 0x34) & 0xfff0 | 1;
    if ((*(short *)((longlong)puVar4 + 0x36) == 0) && (*(char *)((longlong)plVar1 + 0x2c) != '\0'))
    {
      (*DAT_14011cb10)(plVar1[8],*puVar4);
    }
  } while( true );
}

