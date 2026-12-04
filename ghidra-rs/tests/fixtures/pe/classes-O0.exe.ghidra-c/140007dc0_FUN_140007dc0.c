
void FUN_140007dc0(ulonglong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ULONG_PTR *pUVar4;
  ulonglong *puVar5;
  int iVar6;
  
  pUVar4 = (ULONG_PTR *)FUN_140038b30();
  puVar5 = (ulonglong *)*pUVar4;
  if (puVar5 != (ulonglong *)0x0) {
    puVar1 = puVar5 + 0xc;
    uVar2 = puVar5[0xc];
    if ((uVar2 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
      *(int *)(puVar5 + 7) = -(int)puVar5[7];
      *(int *)(pUVar4 + 1) = (int)pUVar4[1] + 1;
    }
    else {
      *pUVar4 = 0;
    }
    param_1 = puVar1;
    FUN_1400113c0((ULONG_PTR)puVar1);
    uVar3 = *puVar1;
    pUVar4 = (ULONG_PTR *)FUN_140038b30();
    if ((uVar3 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
      iVar6 = -(int)puVar5[7];
      if (iVar6 < 0) {
        iVar6 = (int)puVar5[7];
      }
      param_2 = (ulonglong)(iVar6 + 1U);
      *(uint *)(puVar5 + 7) = iVar6 + 1U;
      param_1 = (ulonglong *)*pUVar4;
      if (puVar5 != param_1) {
        puVar5[6] = (ulonglong)param_1;
        *pUVar4 = (ULONG_PTR)puVar5;
      }
      *(int *)(pUVar4 + 1) = (int)pUVar4[1] + -1;
    }
    else {
      if (*pUVar4 != 0) goto LAB_140007ddc;
      *pUVar4 = (ULONG_PTR)puVar5;
    }
    if ((uVar2 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
      puVar5 = (ulonglong *)FUN_140005ba0((undefined *)puVar5[5],param_2,param_3,param_4);
                    /* WARNING: Subroutine does not return */
      FUN_140002df0(puVar5);
    }
  }
LAB_140007ddc:
                    /* WARNING: Subroutine does not return */
  FUN_140005b00(param_1,param_2,param_3,param_4);
}

