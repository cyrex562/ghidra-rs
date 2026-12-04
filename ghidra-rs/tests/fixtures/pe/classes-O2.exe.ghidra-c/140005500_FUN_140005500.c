
void FUN_140005500(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  undefined *puVar3;
  longlong lVar4;
  longlong *plVar5;
  undefined8 *puVar6;
  int iVar7;
  
  if (param_1 != 0) {
    puVar6 = (undefined8 *)0xa0;
    puVar2 = (undefined8 *)FUN_1400363e0(0xa0);
    if (puVar2 == (undefined8 *)0x0) {
LAB_14000560b:
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(puVar6,param_2,param_3,param_4);
    }
    *puVar2 = 0;
    puVar2[1] = 0;
    puVar2[0x12] = 0;
    puVar2[0x13] = 0;
    puVar2[0x10] = 0;
    puVar2[0x11] = 0;
    puVar2[0xe] = 0;
    puVar2[0xf] = 0;
    puVar2[0xc] = 0;
    puVar2[0xd] = 0;
    puVar2[10] = 0;
    puVar2[0xb] = 0;
    puVar2[8] = 0;
    puVar2[9] = 0;
    puVar2[6] = 0;
    puVar2[7] = 0;
    puVar2[4] = 0;
    puVar2[5] = 0;
    puVar2[2] = 0;
    puVar2[3] = 0;
    puVar2[1] = param_1;
    LOCK();
    *(longlong *)(param_1 + -0x98) = *(longlong *)(param_1 + -0x98) + 1;
    UNLOCK();
    puVar6 = puVar2 + 0xc;
    puVar2[2] = *(undefined8 *)(param_1 + -0x90);
    puVar3 = FUN_1400030e0();
    puVar2[4] = puVar3;
    puVar3 = FUN_140003180();
    puVar2[5] = puVar3;
    puVar2[0xc] = 0x434c4e47432b2b01;
    lVar4 = FUN_1400360e0();
    *(int *)(lVar4 + 8) = *(int *)(lVar4 + 8) + 1;
    puVar2[0xd] = FUN_140005620;
    FUN_14000e9b0((ULONG_PTR)puVar6);
    uVar1 = puVar2[0xc];
    plVar5 = (longlong *)FUN_1400360e0();
    if ((uVar1 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
      iVar7 = -*(int *)(puVar2 + 7);
      if (iVar7 < 0) {
        iVar7 = *(int *)(puVar2 + 7);
      }
      *(int *)(puVar2 + 7) = iVar7 + 1;
      if (puVar2 != (undefined8 *)*plVar5) {
        puVar2[6] = (undefined8 *)*plVar5;
        *plVar5 = (longlong)puVar2;
      }
      *(int *)(plVar5 + 1) = (int)plVar5[1] + -1;
    }
    else {
      if (*plVar5 != 0) goto LAB_14000560b;
      *plVar5 = (longlong)puVar2;
    }
  }
  return;
}

