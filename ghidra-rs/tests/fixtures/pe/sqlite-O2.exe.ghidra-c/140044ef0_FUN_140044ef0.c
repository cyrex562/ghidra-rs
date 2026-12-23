
undefined1 FUN_140044ef0(longlong *param_1,uint param_2)

{
  byte bVar1;
  char cVar2;
  longlong *plVar3;
  code *pcVar4;
  longlong lVar5;
  uint uVar6;
  int iVar7;
  
  bVar1 = *(byte *)((longlong)param_1 + 9);
  if ((((*(char *)((longlong)param_1 + 0x13) != '\0') && (param_2 != 4)) && (param_2 != 2)) ||
     (param_2 == bVar1)) goto LAB_140044f18;
  *(char *)((longlong)param_1 + 9) = (char)param_2;
  if ((((param_2 & 1) != 0) || ((bVar1 & 5) != 1)) || ((char)param_1[1] != '\0')) {
    if (param_2 == 2) {
      plVar3 = (longlong *)param_1[10];
      if (*plVar3 != 0) {
        (**(code **)(*plVar3 + 8))(plVar3);
        *plVar3 = 0;
      }
    }
    goto LAB_140044f18;
  }
  plVar3 = (longlong *)param_1[10];
  if (*plVar3 != 0) {
    (**(code **)(*plVar3 + 8))(plVar3);
    *plVar3 = 0;
  }
  if (1 < *(byte *)((longlong)param_1 + 0x16)) {
    pcVar4 = *(code **)(*param_1 + 0x30);
    if (pcVar4 != (code *)0x0) {
      (*pcVar4)(*param_1,param_1[0x1b],0);
    }
    goto LAB_140044f18;
  }
  cVar2 = *(char *)((longlong)param_1 + 0x15);
  if (cVar2 == '\0') {
    uVar6 = FUN_14002afa0(param_1);
    if (*(char *)((longlong)param_1 + 0x15) == '\x01') goto LAB_140044fb1;
    if (uVar6 == 0) goto LAB_140044ff5;
  }
  else {
    if (cVar2 == '\x01') {
LAB_140044fb1:
      bVar1 = *(byte *)((longlong)param_1 + 0x16);
      if ((5 < bVar1) || ((0x23U >> (bVar1 & 0x1f) & 1) == 0)) goto LAB_140044ff5;
      if (*(char *)((longlong)param_1 + 0x11) != '\0') {
joined_r0x000140044ff3:
        if (bVar1 != 5) {
          *(undefined1 *)((longlong)param_1 + 0x16) = 2;
        }
        goto LAB_140044ff5;
      }
      iVar7 = (**(code **)(*(longlong *)param_1[9] + 0x38))((longlong *)param_1[9],2);
      if (iVar7 == 0) {
        bVar1 = *(byte *)((longlong)param_1 + 0x16);
        goto joined_r0x000140044ff3;
      }
    }
    else {
LAB_140044ff5:
      pcVar4 = *(code **)(*param_1 + 0x30);
      if (pcVar4 != (code *)0x0) {
        (*pcVar4)(*param_1,param_1[0x1b],0);
      }
      if (cVar2 == '\x01') {
        lVar5 = *(longlong *)param_1[9];
        if (lVar5 != 0) {
          if (*(char *)((longlong)param_1 + 0x11) == '\0') {
            (**(code **)(lVar5 + 0x40))((longlong *)param_1[9],1);
          }
          if (*(char *)((longlong)param_1 + 0x16) != '\x05') {
            *(undefined1 *)((longlong)param_1 + 0x16) = 1;
          }
        }
        *(char *)((longlong)param_1 + 0x17) = (char)param_1[2];
        goto LAB_140044f18;
      }
    }
    if (cVar2 != '\0') goto LAB_140044f18;
  }
  FUN_140026d50((longlong)param_1);
LAB_140044f18:
  return *(undefined1 *)((longlong)param_1 + 9);
}

