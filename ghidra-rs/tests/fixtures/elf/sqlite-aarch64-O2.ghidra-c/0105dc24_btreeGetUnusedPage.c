
undefined8 btreeGetUnusedPage(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  short sVar2;
  undefined8 uVar3;
  undefined1 *puVar4;
  long *plVar5;
  undefined1 uVar6;
  long lVar7;
  code *pcVar8;
  long lVar9;
  undefined8 uVar10;
  long lVar11;
  long local_18;
  
  iVar1 = (int)param_2;
  uVar3 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_18);
  if ((int)uVar3 == 0) {
    puVar4 = *(undefined1 **)(local_18 + 0x10);
    if (iVar1 == *(int *)(puVar4 + 4)) {
      local_18 = *(long *)(puVar4 + 0x70);
    }
    else {
      uVar3 = *(undefined8 *)(local_18 + 8);
      *(long *)(puVar4 + 0x70) = local_18;
      *(int *)(puVar4 + 4) = iVar1;
      *(long **)(puVar4 + 0x48) = param_1;
      *(undefined8 *)(puVar4 + 0x50) = uVar3;
      uVar6 = 100;
      if (iVar1 != 1) {
        uVar6 = 0;
      }
      puVar4[9] = uVar6;
    }
    sVar2 = *(short *)(local_18 + 0x36);
    *param_3 = puVar4;
    if (sVar2 < 2) {
      uVar3 = 0;
      *puVar4 = 0;
    }
    else {
      if ((*(ushort *)(local_18 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar7 = *(long *)(local_18 + 0x28);
        iVar1 = *(int *)(local_18 + 0x30);
        uVar3 = *(undefined8 *)(local_18 + 8);
        lVar9 = *(long *)(lVar7 + 0xc0);
        plVar5 = *(long **)(lVar7 + 0x48);
        lVar11 = *plVar5;
        uVar10 = *(undefined8 *)(lVar7 + 0xa8);
        *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
        pcVar8 = *(code **)(lVar11 + 0x90);
        *(long *)(lVar7 + 0xa8) = local_18;
        *(undefined8 *)(local_18 + 0x20) = uVar10;
        (*pcVar8)(plVar5,lVar9 * (ulong)(iVar1 - 1),uVar3);
      }
      *param_3 = 0;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10917,&DAT_01004379);
      uVar3 = 0xb;
    }
  }
  else {
    *param_3 = 0;
  }
  return uVar3;
}

