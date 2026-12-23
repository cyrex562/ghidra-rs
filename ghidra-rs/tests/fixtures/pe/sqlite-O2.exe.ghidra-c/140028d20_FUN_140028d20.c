
void FUN_140028d20(undefined8 *param_1)

{
  undefined8 *puVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  
  puVar1 = (undefined8 *)*param_1;
  do {
    if (puVar1 == (undefined8 *)0x0) {
      return;
    }
    plVar2 = (longlong *)puVar1[3];
    lVar3 = puVar1[8];
    if ((undefined8 *)plVar2[2] == puVar1) {
      plVar2[2] = lVar3;
    }
    lVar4 = puVar1[7];
    if (lVar4 == 0) {
      plVar2[1] = lVar3;
      if (lVar3 != 0) goto LAB_140028d89;
      *plVar2 = 0;
      *(undefined1 *)((longlong)plVar2 + 0x2d) = 2;
    }
    else {
      *(longlong *)(lVar4 + 0x40) = lVar3;
      if (lVar3 == 0) {
        *plVar2 = lVar4;
      }
      else {
LAB_140028d89:
        *(longlong *)(lVar3 + 0x38) = lVar4;
      }
    }
    *(ushort *)((longlong)puVar1 + 0x34) =
         (ushort)*(undefined4 *)((longlong)puVar1 + 0x34) & 0xfff0 | 1;
    if ((*(short *)((longlong)puVar1 + 0x36) == 0) && (*(char *)((longlong)plVar2 + 0x2c) != '\0'))
    {
      (*DAT_14011cb10)(plVar2[8],*puVar1,0);
    }
    puVar1 = (undefined8 *)*param_1;
  } while( true );
}

