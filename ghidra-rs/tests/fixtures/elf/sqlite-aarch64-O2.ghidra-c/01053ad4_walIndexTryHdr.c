
undefined8 walIndexTryHdr(long param_1,undefined4 *param_2)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  int local_60;
  int iStack_5c;
  int iStack_58;
  int iStack_54;
  int local_50;
  int iStack_4c;
  int local_48;
  int iStack_44;
  int local_40;
  int iStack_3c;
  int iStack_38;
  int iStack_34;
  
  plVar4 = (long *)**(long **)(param_1 + 0x30);
  lVar6 = plVar4[1];
  lVar5 = *plVar4;
  lVar8 = plVar4[3];
  lVar7 = plVar4[2];
  lVar10 = plVar4[5];
  lVar9 = plVar4[4];
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(long **)(param_1 + 8) + 0x78))();
  }
  uVar3 = 1;
  if ((((lVar5 == plVar4[6] && lVar6 == plVar4[7]) && (lVar7 == plVar4[8] && lVar8 == plVar4[9])) &&
       (lVar9 == plVar4[10] && lVar10 == plVar4[0xb])) &&
     (iStack_54._0_1_ = (char)((ulong)lVar6 >> 0x20), (char)iStack_54 != '\0')) {
    local_60 = (int)lVar5;
    iStack_5c = (int)((ulong)lVar5 >> 0x20);
    iStack_58 = (int)lVar6;
    iStack_54 = (int)((ulong)lVar6 >> 0x20);
    iVar1 = local_60 + iStack_58 + iStack_5c + local_60;
    local_50 = (int)lVar7;
    iStack_4c = (int)((ulong)lVar7 >> 0x20);
    iVar2 = iStack_54 + iStack_5c + local_60 + iVar1;
    iVar1 = iVar1 + local_50 + iVar2;
    local_48 = (int)lVar8;
    iStack_44 = (int)((ulong)lVar8 >> 0x20);
    iVar2 = iStack_4c + iVar2 + iVar1;
    local_40 = (int)lVar9;
    iVar1 = iVar1 + local_48 + iVar2;
    iStack_38 = (int)lVar10;
    iVar2 = iStack_44 + iVar2 + iVar1;
    iVar1 = iVar1 + local_40 + iVar2;
    if (iVar1 == iStack_38) {
      iStack_3c = (int)((ulong)lVar9 >> 0x20);
      iStack_34 = (int)((ulong)lVar10 >> 0x20);
      if (iStack_3c + iVar2 + iVar1 == iStack_34) {
        uVar3 = 0;
        if (((((*(long *)(param_1 + 0x48) != lVar5 || *(long *)(param_1 + 0x50) != lVar6) ||
              *(long *)(param_1 + 0x58) != lVar7) || *(long *)(param_1 + 0x60) != lVar8) ||
            *(long *)(param_1 + 0x68) != lVar9) || *(long *)(param_1 + 0x70) != lVar10) {
          *param_2 = 1;
          *(long *)(param_1 + 0x50) = lVar6;
          *(long *)(param_1 + 0x48) = lVar5;
          *(long *)(param_1 + 0x60) = lVar8;
          *(long *)(param_1 + 0x58) = lVar7;
          *(long *)(param_1 + 0x70) = lVar10;
          *(long *)(param_1 + 0x68) = lVar9;
          *(uint *)(param_1 + 0x38) =
               CONCAT22(*(undefined2 *)(param_1 + 0x56),*(undefined2 *)(param_1 + 0x56)) & 0x1fe00;
        }
      }
    }
  }
  return uVar3;
}

