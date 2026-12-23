
int FUN_140025ef0(longlong *param_1,uint param_2,longlong *param_3,ulonglong param_4)

{
  int *piVar1;
  ushort uVar2;
  longlong lVar3;
  int iVar4;
  longlong *plVar5;
  undefined1 (*pauVar6) [16];
  ulonglong uVar7;
  longlong local_50;
  uint local_44;
  
  local_44 = 0;
  if (param_2 < 2) {
    if (param_2 == 0) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0xe38e
                   );
      return 0xb;
    }
LAB_140025f55:
    iVar4 = FUN_140026150(param_1,param_2,param_3,param_4);
    return iVar4;
  }
  if (((param_4 & 2) == 0) && (*(char *)((longlong)param_1 + 0x15) != '\x01')) goto LAB_140025f55;
  if (param_1[0x24] != 0) {
    iVar4 = FUN_140023ee0(param_1[0x24],param_2,&local_44);
    if (iVar4 != 0) {
      *param_3 = 0;
      return iVar4;
    }
    param_4 = param_4 & 0xffffffff;
    if (local_44 != 0) goto LAB_140025f55;
  }
  local_50 = 0;
  uVar7 = (ulonglong)(param_2 - 1);
  iVar4 = (**(code **)(*(longlong *)param_1[9] + 0x88))
                    ((longlong *)param_1[9],param_1[0x18] * uVar7,param_1[0x18],&local_50);
  if ((iVar4 != 0) || (local_50 == 0)) {
    if (iVar4 == 0) {
      param_4 = param_4 & 0xffffffff;
      goto LAB_140025f55;
    }
    goto LAB_14002603c;
  }
  if (((*(byte *)((longlong)param_1 + 0x15) < 2) && ((char)param_1[2] == '\0')) ||
     (plVar5 = (longlong *)(*DAT_14011cb08)(*(undefined8 *)(param_1[0x23] + 0x40),param_2,0),
     plVar5 == (longlong *)0x0)) {
LAB_14002608e:
    lVar3 = local_50;
    pauVar6 = (undefined1 (*) [16])param_1[0x15];
    if (pauVar6 == (undefined1 (*) [16])0x0) {
      uVar2 = *(ushort *)(param_1 + 0x16);
      pauVar6 = (undefined1 (*) [16])FUN_140002c10((ulonglong)uVar2 + 0x48);
      if (pauVar6 == (undefined1 (*) [16])0x0) {
        (**(code **)(*(longlong *)param_1[9] + 0x90))
                  ((longlong *)param_1[9],uVar7 * param_1[0x18],lVar3);
        iVar4 = 7;
LAB_14002603c:
        *param_3 = 0;
        return iVar4;
      }
      FUN_1400d1de0(pauVar6,0,(ulonglong)uVar2 + 0x48);
      *(undefined1 **)pauVar6[1] = pauVar6[4] + 8;
      *(undefined4 *)(pauVar6[3] + 4) = 0x10020;
      *(longlong **)(pauVar6[2] + 8) = param_1;
    }
    else {
      param_1[0x15] = *(longlong *)pauVar6[2];
      *(undefined8 *)pauVar6[2] = 0;
      **(undefined8 **)pauVar6[1] = 0;
    }
    *(uint *)pauVar6[3] = param_2;
    *(longlong *)(*pauVar6 + 8) = lVar3;
    *(int *)(param_1 + 0x13) = (int)param_1[0x13] + 1;
  }
  else {
    pauVar6 = (undefined1 (*) [16])plVar5[1];
    if (*(longlong *)*pauVar6 == 0) {
      pauVar6 = (undefined1 (*) [16])FUN_140026530(param_1[0x23],param_2,plVar5);
      if (pauVar6 == (undefined1 (*) [16])0x0) goto LAB_14002608e;
    }
    else {
      piVar1 = (int *)(param_1[0x23] + 0x18);
      *piVar1 = *piVar1 + 1;
      *(short *)(pauVar6[3] + 6) = *(short *)(pauVar6[3] + 6) + 1;
    }
    (**(code **)(*(longlong *)param_1[9] + 0x90))
              ((longlong *)param_1[9],uVar7 * param_1[0x18],local_50);
  }
  *param_3 = (longlong)pauVar6;
  return 0;
}

