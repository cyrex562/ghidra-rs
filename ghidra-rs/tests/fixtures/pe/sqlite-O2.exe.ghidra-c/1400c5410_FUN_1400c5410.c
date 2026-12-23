
void FUN_1400c5410(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  ulonglong *puVar2;
  longlong *plVar3;
  int iVar4;
  byte *pbVar5;
  byte *pbVar6;
  byte *pbVar7;
  byte bVar8;
  bool bVar9;
  
  puVar2 = (ulonglong *)*param_3;
  uVar1 = (ushort)puVar2[1];
  bVar8 = (&DAT_1400fd450)[uVar1 & 0x3f];
  if (1 < bVar8 - 1) {
    if (bVar8 == 3) {
      if (((~uVar1 & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
        pbVar5 = (byte *)puVar2[2];
      }
      else {
        if ((uVar1 & 1) != 0) {
          return;
        }
        pbVar5 = (byte *)FUN_140033110(puVar2,1);
      }
      if (pbVar5 == (byte *)0x0) {
        return;
      }
      bVar8 = *pbVar5;
      pbVar6 = pbVar5;
      if (bVar8 != 0) {
        do {
          pbVar7 = pbVar5 + 1;
          bVar9 = 0xbf < bVar8;
          bVar8 = pbVar5[1];
          pbVar5 = pbVar7;
          if ((char)bVar8 < -0x40 && bVar9) {
            do {
              pbVar6 = pbVar6 + 1;
              bVar8 = pbVar7[1];
              pbVar7 = pbVar7 + 1;
              pbVar5 = pbVar7;
            } while ((char)bVar8 < -0x40);
          }
        } while (bVar8 != 0);
      }
      iVar4 = (int)pbVar5 - (int)pbVar6;
      plVar3 = (longlong *)*param_1;
      bVar8 = *(byte *)((longlong)plVar3 + 9);
      goto joined_r0x0001400c551a;
    }
    if (bVar8 != 4) {
      plVar3 = (longlong *)*param_1;
      if ((*(byte *)((longlong)plVar3 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar3 + 1) = 1;
        return;
      }
      FUN_140032c20(plVar3);
      return;
    }
  }
  if (((uVar1 & 2) == 0) || (*(char *)((longlong)puVar2 + 10) != '\x01')) {
    if ((uVar1 & 0x10) == 0) {
      iVar4 = 0;
      if ((uVar1 & 1) == 0) {
        iVar4 = FUN_1400330e0(puVar2,1);
      }
    }
    else {
      iVar4 = *(int *)((longlong)puVar2 + 0xc);
      if ((uVar1 & 0x4000) != 0) {
        iVar4 = iVar4 + (int)*puVar2;
      }
    }
  }
  else {
    iVar4 = *(int *)((longlong)puVar2 + 0xc);
  }
  plVar3 = (longlong *)*param_1;
  bVar8 = *(byte *)((longlong)plVar3 + 9);
joined_r0x0001400c551a:
  if ((bVar8 & 0x24) == 0) {
    *plVar3 = (longlong)iVar4;
    *(undefined2 *)(plVar3 + 1) = 4;
    return;
  }
  FUN_140034420(plVar3,(longlong)iVar4);
  return;
}

