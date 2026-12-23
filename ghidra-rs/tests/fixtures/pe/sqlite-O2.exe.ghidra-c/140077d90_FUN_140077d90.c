
void FUN_140077d90(ulonglong *param_1,byte *param_2,byte *param_3,undefined8 param_4,
                  undefined4 param_5,undefined4 param_6,undefined4 param_7,byte param_8,int param_9)

{
  byte bVar1;
  undefined1 uVar2;
  byte bVar3;
  longlong *plVar4;
  uint *puVar5;
  longlong lVar6;
  byte *pbVar7;
  byte bVar8;
  byte *pbVar9;
  
  if ((int)param_1[6] != 0) {
    return;
  }
  uVar2 = (undefined1)param_4;
  pbVar9 = param_3;
  if (param_9 == 0) {
    pbVar7 = param_2;
    if (((param_2[5] & 1) == 0) &&
       ((param_3 == (byte *)0x0 || (pbVar7 = param_3, (param_3[5] & 1) == 0)))) {
      plVar4 = FUN_140055ee0(param_1,param_2);
      pbVar7 = param_3;
      goto joined_r0x000140077e1a;
    }
  }
  else {
    pbVar7 = param_3;
    if (((param_3[5] & 1) == 0) &&
       ((param_2 == (byte *)0x0 || (pbVar7 = param_2, (param_2[5] & 1) == 0)))) {
      plVar4 = FUN_140055ee0(param_1,param_3);
      pbVar7 = param_2;
joined_r0x000140077e1a:
      if (plVar4 != (longlong *)0x0) goto LAB_140077e24;
    }
  }
  plVar4 = FUN_140055ee0(param_1,pbVar7);
LAB_140077e24:
  puVar5 = FUN_14007bd30((char *)param_3,pbVar7,pbVar9,param_4);
  bVar1 = (byte)puVar5;
  puVar5 = FUN_14007bd30((char *)param_2,pbVar7,pbVar9,param_4);
  bVar3 = (byte)puVar5;
  if ((char)bVar1 < 'A' || (char)bVar3 < 'A') {
    if ((char)bVar3 < 'A') {
      bVar3 = bVar1;
    }
    bVar8 = bVar3 | 0x40;
  }
  else {
    bVar8 = 0x43;
    if (bVar1 < 0x43) {
      bVar8 = (0x42 < bVar3) * '\x02' | 0x41;
    }
  }
  FUN_140073cc0((longlong *)param_1[2],uVar2,param_6,param_7,param_5,plVar4,0xfffffffe);
  lVar6 = (longlong)*(int *)(param_1[2] + 0x98);
  if (0 < lVar6) {
    *(ushort *)(*(longlong *)(param_1[2] + 0x90) + -0x16 + lVar6 * 0x18) = (ushort)(bVar8 | param_8)
    ;
  }
  return;
}

