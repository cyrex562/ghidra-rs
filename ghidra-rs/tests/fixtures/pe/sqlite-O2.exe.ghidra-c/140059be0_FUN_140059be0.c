
void FUN_140059be0(longlong *param_1,int param_2)

{
  int iVar1;
  longlong lVar2;
  uint uVar3;
  longlong *plVar4;
  longlong lVar5;
  undefined4 uVar6;
  char *pcVar7;
  
  pcVar7 = "COMMIT";
  if (param_2 == 0xc) {
    pcVar7 = "ROLLBACK";
  }
  lVar5 = *param_1;
  if (((*(code **)(lVar5 + 0x1f8) == (code *)0x0) || (*(char *)(lVar5 + 0xc5) != '\0')) ||
     (*(char *)((longlong)param_1 + 0x10c) != '\0')) {
LAB_140059c2c:
    plVar4 = (longlong *)param_1[2];
    if (plVar4 == (longlong *)0x0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar4 = FUN_1400119b0(param_1);
      if (plVar4 == (longlong *)0x0) {
        return;
      }
    }
    iVar1 = (int)plVar4[0x13];
    lVar5 = (longlong)iVar1;
    uVar3 = (uint)(param_2 == 0xc);
    if (iVar1 < *(int *)((longlong)plVar4 + 0x9c)) {
      *(int *)(plVar4 + 0x13) = iVar1 + 1;
      lVar2 = plVar4[0x12];
      *(undefined8 *)(lVar2 + lVar5 * 0x18) = 0x100000001;
      *(uint *)(lVar2 + 8 + lVar5 * 0x18) = uVar3;
      *(undefined4 *)(lVar2 + 0xc + lVar5 * 0x18) = 0;
      *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar4,1,1,uVar3,0);
    }
  }
  else {
    uVar3 = (**(code **)(lVar5 + 0x1f8))
                      (*(undefined8 *)(lVar5 + 0x200),0x16,pcVar7,0,0,param_1[0x2a]);
    if (uVar3 == 1) {
      uVar6 = 0x17;
    }
    else {
      if ((uVar3 & 0xfffffffd) == 0) {
        if (uVar3 != 0) {
          return;
        }
        goto LAB_140059c2c;
      }
      uVar6 = 1;
    }
    FUN_1400117e0(param_1);
    *(undefined4 *)(param_1 + 3) = uVar6;
  }
  return;
}

