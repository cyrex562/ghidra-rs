
undefined8 FUN_14004f2b0(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  byte *pbVar2;
  byte *pbVar3;
  longlong lVar4;
  byte *pbVar5;
  uint uVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  undefined1 local_a0 [92];
  undefined2 local_44;
  
  if (param_3 == (undefined8 *)0x0) {
    return 0;
  }
  pbVar2 = (byte *)*param_3;
  if (pbVar2 == (byte *)0x0) {
    return 0;
  }
  pbVar3 = (byte *)param_3[2];
  if (pbVar3 == (byte *)0x0) {
    return 0;
  }
  lVar9 = *param_1;
  lVar4 = param_1[1];
  lVar7 = FUN_14001a970(lVar9,pbVar2,lVar4);
  if (lVar7 == 0) {
    return 0;
  }
  pbVar5 = (byte *)param_3[1];
  if (pbVar5 != (byte *)0x0) {
    lVar8 = 0;
    do {
      bVar1 = pbVar2[lVar8];
      if (bVar1 == pbVar5[lVar8]) {
        if ((ulonglong)bVar1 == 0) goto code_r0x00014004f353;
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar5[lVar8]]) {
        lVar9 = FUN_14004f0d0(lVar9,pbVar5,lVar4);
        if (lVar9 == 0) break;
        uVar6 = *(uint *)(lVar9 + 100);
        goto LAB_14004f38e;
      }
      lVar8 = lVar8 + 1;
    } while( true );
  }
  goto LAB_14004f3c2;
LAB_14004f38e:
  *(uint *)(lVar9 + 100) = uVar6 & 0xfffffffb;
  FUN_14004f4c0(pbVar3,(ulonglong)(*(ushort *)(lVar9 + 0x5e) + 1),*(longlong *)(lVar9 + 0x10),lVar9)
  ;
  *(byte *)(lVar9 + 100) = *(byte *)(lVar9 + 100) | 0x80;
  if (*(longlong *)(lVar9 + 0x48) != 0) {
    return 0;
  }
  *(undefined2 *)(lVar7 + 0x3a) = **(undefined2 **)(lVar9 + 0x10);
  goto LAB_14004f3ea;
code_r0x00014004f353:
  for (lVar9 = *(longlong *)(lVar7 + 0x10); lVar9 != 0; lVar9 = *(longlong *)(lVar9 + 0x28)) {
    uVar6 = *(uint *)(lVar9 + 100);
    if ((uVar6 & 3) == 2) goto LAB_14004f38e;
  }
LAB_14004f3c2:
  local_44 = *(undefined2 *)(lVar7 + 0x3c);
  FUN_14004f4c0(pbVar3,1,lVar7 + 0x3a,(longlong)local_a0);
  *(undefined2 *)(lVar7 + 0x3c) = local_44;
LAB_14004f3ea:
  *(byte *)(lVar7 + 0x30) = *(byte *)(lVar7 + 0x30) | 0x10;
  return 0;
}

