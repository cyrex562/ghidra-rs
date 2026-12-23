
undefined8 FUN_140054970(longlong *param_1,undefined8 *param_2,uint param_3)

{
  ushort uVar1;
  undefined8 *puVar2;
  longlong *plVar3;
  longlong lVar4;
  ushort uVar5;
  uint uVar6;
  longlong *plVar7;
  
  if ((int)param_3 < (int)(uint)*(byte *)(*param_1 + 0x29)) {
    puVar2 = (undefined8 *)param_1[1];
    plVar7 = &DAT_1400fff00;
    if (puVar2 != (undefined8 *)0x0) {
      if ((puVar2[0x15] == 0) || (*(ushort *)(puVar2 + 0x19) <= param_3)) {
        plVar3 = (longlong *)*puVar2;
        *(undefined4 *)(plVar3 + 10) = 0x19;
        FUN_140020a40(plVar3,0x19);
      }
      else {
        plVar7 = (longlong *)(puVar2[0x15] + (ulonglong)param_3 * 0x38);
      }
    }
    if ((*(ushort *)(plVar7 + 1) & 0x800) != 0) {
      *(ushort *)(plVar7 + 1) = *(ushort *)(plVar7 + 1) & 0xe7ff | 0x1000;
    }
    if (puVar2 != (undefined8 *)0x0) {
      if ((*(uint *)(puVar2 + 7) != 0) || (uVar6 = 0, *(char *)((longlong)*puVar2 + 99) != '\0')) {
        uVar6 = FUN_1400303b0((longlong *)*puVar2,*(uint *)(puVar2 + 7));
      }
      *(uint *)(puVar2 + 7) = uVar6;
    }
    plVar3 = (longlong *)*param_2;
    if ((*(byte *)((longlong)plVar3 + 9) & 0x24) != 0) {
      FUN_140032c20(plVar3);
    }
    lVar4 = plVar7[1];
    *plVar3 = *plVar7;
    plVar3[1] = lVar4;
    plVar3[2] = plVar7[2];
    uVar1 = *(ushort *)(plVar3 + 1);
    uVar5 = uVar1 & 0xfbff;
    *(ushort *)(plVar3 + 1) = uVar5;
    if (((uVar1 & 0x12) != 0) && ((*(byte *)((longlong)plVar7 + 9) & 8) == 0)) {
      *(ushort *)(plVar3 + 1) = uVar5 | 0x1000;
      FUN_14000d550(plVar3);
    }
  }
  else {
    FUN_14000d700(param_2,(undefined8 *)
                          param_1[(ulonglong)(param_3 - *(byte *)(*param_1 + 0x29)) + 3],-1,'\x01',
                  (undefined *)0xffffffffffffffff);
  }
  return 0;
}

