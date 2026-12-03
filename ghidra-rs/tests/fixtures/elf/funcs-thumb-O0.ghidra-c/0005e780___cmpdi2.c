
i32 __cmpdi2(i64 a,i64 b)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  
  iVar4 = (int)((ulonglong)b >> 0x20);
  uVar3 = (uint)b;
  iVar2 = (int)((ulonglong)a >> 0x20);
  uVar1 = (uint)a;
                    /* Unresolved local var: i32 cmp1@[???] */
  return ((uint)((int)(iVar4 - (iVar2 + (uint)(uVar3 < uVar1))) < 0 !=
                (SBORROW4(iVar4,iVar2) != SBORROW4(iVar4 - iVar2,(uint)(uVar3 < uVar1)))) -
         (uint)((int)(iVar2 - (iVar4 + (uint)(uVar1 < uVar3))) < 0 !=
               (SBORROW4(iVar2,iVar4) != SBORROW4(iVar2 - iVar4,(uint)(uVar1 < uVar3))))) + 1;
}

