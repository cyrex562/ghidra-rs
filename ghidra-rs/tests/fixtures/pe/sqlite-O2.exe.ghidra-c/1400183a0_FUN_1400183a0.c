
int FUN_1400183a0(longlong *param_1,byte *param_2,int param_3,uint param_4,undefined8 param_5,
                 longlong param_6,longlong param_7,longlong param_8,longlong param_9,
                 longlong param_10,int *param_11)

{
  longlong lVar1;
  int iVar2;
  ulonglong uVar3;
  undefined1 (*pauVar4) [16];
  uint uVar5;
  uint uVar6;
  
  if (((param_2 != (byte *)0x0) && (param_6 == 0 || param_8 == 0)) &&
     ((param_7 != 0) != (param_8 == 0))) {
    if (((0xffffff7e < param_3 - 0x80U) && ((param_9 == 0) == (param_10 == 0))) &&
       (uVar3 = FUN_1400d1d60((longlong)param_2), (uVar3 & 0x3fffff00) == 0)) {
      uVar5 = param_4 & 0x380800;
      uVar6 = param_4 & 7;
      if (2 < uVar6 - 1) {
        if (uVar6 == 5) {
          iVar2 = FUN_1400183a0(param_1,param_2,param_3,uVar5 | 1,param_5,param_6,param_7,param_8,
                                param_9,param_10,param_11);
          if ((iVar2 != 0) ||
             (iVar2 = FUN_1400183a0(param_1,param_2,param_3,uVar5 | 2,param_5,param_6,param_7,
                                    param_8,param_9,param_10,param_11), iVar2 != 0)) {
            return iVar2;
          }
          uVar6 = 3;
        }
        else if (uVar6 == 4) {
          uVar6 = 2;
        }
        else {
          uVar6 = 1;
        }
      }
      pauVar4 = FUN_140018730((longlong)param_1,param_2,param_3,uVar6,'\0');
      if (((pauVar4 == (undefined1 (*) [16])0x0) || ((*(uint *)(*pauVar4 + 4) & 3) != uVar6)) ||
         (param_3 != (char)(*pauVar4)[0])) {
        if (param_6 == 0 && param_8 == 0) {
          return 0;
        }
      }
      else {
        if ((int)param_1[0x1b] != 0) {
          FUN_14000a390(param_1,5,0x14010881c);
          return 5;
        }
        for (lVar1 = param_1[1]; lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x10)) {
          *(uint *)(lVar1 + 0xd0) = *(uint *)(lVar1 + 0xd0) & 0xfffffffc | 1;
        }
      }
      pauVar4 = FUN_140018730((longlong)param_1,param_2,param_3,uVar6,'\x01');
      if (pauVar4 == (undefined1 (*) [16])0x0) {
        return 7;
      }
      FUN_1400d0b90((longlong)param_1,(longlong)pauVar4);
      if (param_11 != (int *)0x0) {
        *param_11 = *param_11 + 1;
      }
      uVar6 = *(uint *)(*pauVar4 + 4);
      *(int **)pauVar4[4] = param_11;
      if (param_6 != 0) {
        param_7 = param_6;
      }
      *(uint *)(*pauVar4 + 4) = (uVar6 & 3 | uVar5) ^ 0x200000;
      *(longlong *)(pauVar4[1] + 8) = param_7;
      *(longlong *)pauVar4[2] = param_8;
      *(longlong *)(pauVar4[2] + 8) = param_9;
      *(longlong *)pauVar4[3] = param_10;
      *(undefined8 *)(*pauVar4 + 8) = param_5;
      (*pauVar4)[0] = (char)param_3;
      return 0;
    }
  }
  FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x291c8);
  return 0x15;
}

