
longlong FUN_140042c70(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  char *pcVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong lVar5;
  longlong *plVar6;
  longlong lVar7;
  undefined8 uVar8;
  longlong lVar9;
  ulonglong uVar10;
  
  pcVar2 = (char *)*param_1;
  if ((((char *)param_1[1] == pcVar2) || ((ulonglong)((longlong)param_1[1] - (longlong)pcVar2) < 2))
     || (*pcVar2 != 'd')) {
LAB_140042d80:
    lVar4 = FUN_1400402c0();
    return lVar4;
  }
  bVar1 = pcVar2[1];
  uVar10 = (ulonglong)bVar1;
  if (bVar1 == 0x58) {
    *param_1 = pcVar2 + 2;
    lVar4 = FUN_1400402c0();
    if (((lVar4 != 0) && (lVar5 = FUN_1400402c0(param_1), lVar5 != 0)) &&
       (lVar7 = FUN_140042c70(param_1,uVar10,param_3,param_4), lVar7 != 0)) {
      plVar3 = (longlong *)param_1[0x266];
      lVar9 = plVar3[1];
      plVar6 = plVar3;
      if (lVar9 - 0xfc0U < 0xfffffffffffff010) {
        uVar8 = 0x1000;
        plVar6 = malloc(0x1000);
        if (plVar6 == (longlong *)0x0) {
LAB_140042f26:
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar8,uVar10,param_3,param_4);
        }
        *plVar6 = (longlong)plVar3;
        plVar6[1] = 0;
        param_1[0x266] = plVar6;
        lVar9 = 0;
      }
      plVar6[1] = lVar9 + 0x30;
      *(undefined2 *)((longlong)plVar6 + lVar9 + 0x18) = 0x4052;
      *(byte *)((longlong)plVar6 + lVar9 + 0x1a) =
           *(byte *)((longlong)plVar6 + lVar9 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar6 + lVar9 + 0x10) = &PTR_FUN_140065e10;
      *(longlong *)((longlong)plVar6 + lVar9 + 0x20) = lVar4;
      *(longlong *)((longlong)plVar6 + lVar9 + 0x28) = lVar5;
      *(longlong *)((longlong)plVar6 + lVar9 + 0x30) = lVar7;
      return (longlong)plVar6 + lVar9 + 0x10;
    }
  }
  else if (bVar1 == 0x78) {
    *param_1 = pcVar2 + 2;
    lVar4 = FUN_1400402c0();
    if ((lVar4 != 0) && (lVar5 = FUN_140042c70(param_1,uVar10,param_3,param_4), lVar5 != 0)) {
      plVar3 = (longlong *)param_1[0x266];
      lVar7 = plVar3[1];
      plVar6 = plVar3;
      if (lVar7 - 0xfc0U < 0xfffffffffffff010) {
        uVar8 = 0x1000;
        plVar6 = malloc(0x1000);
        if (plVar6 == (longlong *)0x0) goto LAB_140042f26;
        *plVar6 = (longlong)plVar3;
        plVar6[1] = 0;
        param_1[0x266] = plVar6;
        lVar7 = 0;
      }
      plVar6[1] = lVar7 + 0x30;
      *(undefined2 *)((longlong)plVar6 + lVar7 + 0x18) = 0x4051;
      *(byte *)((longlong)plVar6 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar6 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar6 + lVar7 + 0x10) = &PTR_FUN_140065d60;
      *(longlong *)((longlong)plVar6 + lVar7 + 0x20) = lVar4;
      *(longlong *)((longlong)plVar6 + lVar7 + 0x28) = lVar5;
      *(undefined1 *)((longlong)plVar6 + lVar7 + 0x30) = 1;
      return (longlong)plVar6 + lVar7 + 0x10;
    }
  }
  else {
    if (bVar1 != 0x69) goto LAB_140042d80;
    *param_1 = pcVar2 + 2;
    lVar4 = FUN_14003e5b0(param_1);
    if ((lVar4 != 0) && (lVar5 = FUN_140042c70(param_1,uVar10,param_3,param_4), lVar5 != 0)) {
      plVar3 = (longlong *)param_1[0x266];
      lVar7 = plVar3[1];
      plVar6 = plVar3;
      if (lVar7 - 0xfc0U < 0xfffffffffffff010) {
        uVar8 = 0x1000;
        plVar6 = malloc(0x1000);
        if (plVar6 == (longlong *)0x0) goto LAB_140042f26;
        *plVar6 = (longlong)plVar3;
        plVar6[1] = 0;
        param_1[0x266] = plVar6;
        lVar7 = 0;
      }
      plVar6[1] = lVar7 + 0x30;
      *(undefined2 *)((longlong)plVar6 + lVar7 + 0x18) = 0x4051;
      *(byte *)((longlong)plVar6 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar6 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar6 + lVar7 + 0x10) = &PTR_FUN_140065d60;
      *(longlong *)((longlong)plVar6 + lVar7 + 0x20) = lVar4;
      *(longlong *)((longlong)plVar6 + lVar7 + 0x28) = lVar5;
      *(undefined1 *)((longlong)plVar6 + lVar7 + 0x30) = 0;
      return (longlong)plVar6 + lVar7 + 0x10;
    }
  }
  return 0;
}

