
int FUN_140044d20(longlong *param_1,longlong param_2)

{
  char cVar1;
  int *piVar2;
  longlong lVar3;
  int iVar4;
  longlong *plVar5;
  code *pcVar6;
  code *pcVar7;
  longlong local_28;
  int local_1c;
  
  plVar5 = (longlong *)param_1[0x24];
  if (plVar5 == (longlong *)0x0) {
    local_1c = 0;
    cVar1 = *(char *)((longlong)param_1 + 0x16);
    if ((cVar1 == '\x05') || (cVar1 == '\0')) {
      if (*(char *)((longlong)param_1 + 0x11) == '\0') {
        iVar4 = (**(code **)(*(longlong *)param_1[9] + 0x38))((longlong *)param_1[9],1);
        if (iVar4 != 0) {
          return iVar4;
        }
        cVar1 = *(char *)((longlong)param_1 + 0x16);
      }
      if (cVar1 != '\x05') {
        *(undefined1 *)((longlong)param_1 + 0x16) = 1;
      }
    }
    iVar4 = (**(code **)(*param_1 + 0x38))(*param_1,param_1[0x25],0,&local_1c);
    if ((iVar4 == 0) && (local_1c != 0)) {
      iVar4 = FUN_14002ba00(param_1);
    }
    if (iVar4 != 0) {
      return iVar4;
    }
    plVar5 = (longlong *)param_1[0x24];
    if (plVar5 != (longlong *)0x0) goto LAB_140044d3f;
LAB_140044e59:
    iVar4 = 0;
  }
  else {
LAB_140044d3f:
    if ((*(byte *)((longlong)param_1 + 0x16) < 4) || (*(byte *)((longlong)param_1 + 0x16) == 5)) {
      if (*(char *)((longlong)param_1 + 0x11) != '\0') {
LAB_140044d57:
        *(undefined1 *)((longlong)param_1 + 0x16) = 4;
        goto LAB_140044d5b;
      }
      iVar4 = (**(code **)(*(longlong *)param_1[9] + 0x38))((longlong *)param_1[9],4);
      if (iVar4 == 0) {
        plVar5 = (longlong *)param_1[0x24];
        goto LAB_140044d57;
      }
    }
    else {
LAB_140044d5b:
      iVar4 = FUN_1400299f0(plVar5,param_2,(uint)*(byte *)((longlong)param_1 + 0xf),
                            *(uint *)(param_1 + 0x18),param_1[0x22]);
      param_1[0x24] = 0;
      piVar2 = *(int **)param_1[9];
      if ((piVar2 != (int *)0x0) && (2 < *piVar2)) {
        local_28 = param_1[0x14];
        *(bool *)((longlong)param_1 + 0x1b) = 0 < local_28;
        pcVar7 = FUN_140026150;
        if (0 < local_28) {
          pcVar7 = FUN_140025ef0;
        }
        pcVar6 = FUN_140025ee0;
        if ((int)param_1[6] == 0) {
          pcVar6 = pcVar7;
        }
        param_1[0x21] = (longlong)pcVar6;
        (**(code **)(piVar2 + 0x14))((undefined8 *)param_1[9],0x12,&local_28);
      }
      if (iVar4 == 0) goto LAB_140044e59;
      if ((char)param_1[1] != '\0') {
        return iVar4;
      }
    }
    lVar3 = *(longlong *)param_1[9];
    if (lVar3 != 0) {
      if (*(char *)((longlong)param_1 + 0x11) == '\0') {
        (**(code **)(lVar3 + 0x40))((longlong *)param_1[9],1);
      }
      if (*(char *)((longlong)param_1 + 0x16) != '\x05') {
        *(undefined1 *)((longlong)param_1 + 0x16) = 1;
      }
    }
    *(char *)((longlong)param_1 + 0x17) = (char)param_1[2];
  }
  return iVar4;
}

