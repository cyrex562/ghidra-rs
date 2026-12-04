
longlong FUN_14003f560(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  char *pcVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong *plVar5;
  undefined8 uVar6;
  longlong lVar7;
  char *pcVar8;
  
  pcVar2 = (char *)*param_1;
  if ((pcVar2 != (char *)param_1[1]) && (*pcVar2 == 'D')) {
    pcVar8 = pcVar2 + 1;
    *param_1 = (longlong)pcVar8;
    if ((pcVar8 != (char *)param_1[1]) && ((*pcVar8 == 't' || (*pcVar8 == 'T')))) {
      *param_1 = (longlong)(pcVar2 + 2);
      lVar4 = FUN_1400402c0();
      if ((lVar4 != 0) &&
         ((pcVar2 = (char *)*param_1, pcVar2 != (char *)param_1[1] && (*pcVar2 == 'E')))) {
        *param_1 = (longlong)(pcVar2 + 1);
        plVar3 = (longlong *)param_1[0x266];
        lVar7 = plVar3[1];
        plVar5 = plVar3;
        if (lVar7 - 0xfb0U < 0xfffffffffffff010) {
          uVar6 = 0x1000;
          plVar5 = malloc(0x1000);
          if (plVar5 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
            FUN_140005b00(uVar6,lVar7,pcVar8,param_4);
          }
          *plVar5 = (longlong)plVar3;
          plVar5[1] = 0;
          param_1[0x266] = (longlong)plVar5;
          lVar7 = 0;
        }
        plVar5[1] = lVar7 + 0x40;
        *(undefined2 *)((longlong)plVar5 + lVar7 + 0x18) = 0x403c;
        *(byte *)((longlong)plVar5 + lVar7 + 0x1a) =
             *(byte *)((longlong)plVar5 + lVar7 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar5 + lVar7 + 0x10) = &PTR_FUN_140064e68;
        *(char **)((longlong)plVar5 + lVar7 + 0x20) = "decltype";
        *(undefined8 *)((longlong)plVar5 + lVar7 + 0x28) = 8;
        *(longlong *)((longlong)plVar5 + lVar7 + 0x30) = lVar4;
        puVar1 = (undefined8 *)((longlong)plVar5 + lVar7 + 0x38);
        *puVar1 = 0;
        puVar1[1] = 0;
        return (longlong)plVar5 + lVar7 + 0x10;
      }
    }
  }
  return 0;
}

