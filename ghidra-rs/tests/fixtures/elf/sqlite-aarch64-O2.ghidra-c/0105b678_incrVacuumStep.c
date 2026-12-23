
int incrVacuumStep(long param_1,uint param_2,uint param_3,int param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  undefined4 uVar7;
  long lVar8;
  long local_70;
  uint local_64;
  long local_60;
  undefined4 local_58;
  char local_54 [4];
  
  if (param_3 < 2) {
    uVar6 = 0;
  }
  else {
    uVar6 = 0;
    if (*(uint *)(param_1 + 0x34) != 0) {
      uVar6 = sqlite3PendingByte / *(uint *)(param_1 + 0x34);
    }
    uVar1 = *(uint *)(param_1 + 0x38) / 5 + 1;
    uVar2 = 0;
    if (uVar1 != 0) {
      uVar2 = (param_3 - 2) / uVar1;
    }
    iVar4 = 2;
    if (uVar2 * uVar1 + 1 == uVar6) {
      iVar4 = 3;
    }
    uVar6 = iVar4 + uVar2 * uVar1;
  }
  if (uVar6 != param_3) {
    uVar6 = 0;
    if (*(uint *)(param_1 + 0x34) != 0) {
      uVar6 = sqlite3PendingByte / *(uint *)(param_1 + 0x34);
    }
    if (param_3 != uVar6 + 1) {
      uVar7 = *(undefined4 *)(*(long *)(*(long *)(param_1 + 0x18) + 0x50) + 0x24);
      uVar6 = (uint)CONCAT12((char)((uint)uVar7 >> 8),(ushort)(byte)uVar7);
      uVar6 = uVar6 | (uint)(CONCAT16((char)((uint)uVar7 >> 0x18),
                                      (uint6)CONCAT14((char)((uint)uVar7 >> 0x10),uVar6)) >> 0x20);
      if ((uVar6 & 0xff) == 0 && uVar6 >> 0x10 == 0) {
        return 0x65;
      }
      iVar4 = ptrmapGet(param_1,param_3,local_54,&local_58);
      if (iVar4 != 0) {
        return iVar4;
      }
      if (local_54[0] == '\x02') {
        if (param_4 == 0) {
          iVar4 = allocateBtreePage(param_1,&local_60,&local_70,param_3,1);
          if (iVar4 != 0) {
            return iVar4;
          }
          releasePage(local_60);
        }
      }
      else {
        if (local_54[0] == '\x01') {
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10f01,&DAT_01004379);
          return 0xb;
        }
        iVar4 = btreeGetPage(param_1,param_3,&local_60,0);
        if (iVar4 != 0) {
          return iVar4;
        }
        uVar7 = 2;
        uVar6 = param_2;
        if (param_4 != 0) {
          uVar7 = 0;
          uVar6 = 0;
        }
        do {
          iVar4 = allocateBtreePage(param_1,&local_70,&local_64,uVar6,uVar7);
          if (iVar4 != 0) {
            if (local_60 == 0) {
              return iVar4;
            }
            lVar5 = *(long *)(local_60 + 0x70);
            if ((*(ushort *)(lVar5 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease();
              return iVar4;
            }
            lVar8 = *(long *)(lVar5 + 0x28);
            *(int *)(lVar8 + 0x98) = *(int *)(lVar8 + 0x98) + -1;
            *(undefined8 *)(lVar5 + 0x20) = *(undefined8 *)(lVar8 + 0xa8);
            *(long *)(lVar8 + 0xa8) = lVar5;
            (**(code **)(**(long **)(lVar8 + 0x48) + 0x90))
                      (*(long **)(lVar8 + 0x48),
                       *(long *)(lVar8 + 0xc0) * (ulong)(*(int *)(lVar5 + 0x30) - 1),
                       *(undefined8 *)(lVar5 + 8));
            return iVar4;
          }
          if (local_70 != 0) {
            lVar5 = *(long *)(local_70 + 0x70);
            if ((*(ushort *)(lVar5 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease();
            }
            else {
              lVar8 = *(long *)(lVar5 + 0x28);
              *(int *)(lVar8 + 0x98) = *(int *)(lVar8 + 0x98) + -1;
              *(undefined8 *)(lVar5 + 0x20) = *(undefined8 *)(lVar8 + 0xa8);
              *(long *)(lVar8 + 0xa8) = lVar5;
              (**(code **)(**(long **)(lVar8 + 0x48) + 0x90))
                        (*(long **)(lVar8 + 0x48),
                         *(long *)(lVar8 + 0xc0) * (ulong)(*(int *)(lVar5 + 0x30) - 1),
                         *(undefined8 *)(lVar5 + 8));
            }
          }
        } while ((param_4 != 0) && (param_2 < local_64));
        iVar4 = relocatePage(param_1,local_60,local_54[0],local_58,local_64,param_4);
        releasePage(local_60);
        if (iVar4 != 0) {
          return iVar4;
        }
      }
    }
  }
  if (param_4 == 0) {
    uVar6 = 0;
    if (*(uint *)(param_1 + 0x34) != 0) {
      uVar6 = sqlite3PendingByte / *(uint *)(param_1 + 0x34);
    }
    do {
      while( true ) {
        do {
          uVar1 = param_3;
          param_3 = uVar1 - 1;
        } while ((-2 - uVar6) + param_3 == -1);
        if (1 < param_3) break;
        if (param_3 != 0) goto LAB_0105b79c;
      }
      uVar2 = *(uint *)(param_1 + 0x38) / 5 + 1;
      uVar3 = 0;
      if (uVar2 != 0) {
        uVar3 = (uVar1 - 3) / uVar2;
      }
      iVar4 = 2;
      if (uVar3 * uVar2 + 1 == uVar6) {
        iVar4 = 3;
      }
    } while (param_3 == iVar4 + uVar3 * uVar2);
LAB_0105b79c:
    *(uint *)(param_1 + 0x40) = param_3;
    *(undefined1 *)(param_1 + 0x23) = 1;
  }
  return 0;
}

