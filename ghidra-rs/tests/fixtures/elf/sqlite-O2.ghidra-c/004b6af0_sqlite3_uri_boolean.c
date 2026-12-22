
bool sqlite3_uri_boolean(undefined8 param_1,undefined8 param_2,int param_3)

{
  char cVar1;
  long lVar2;
  bool bVar3;
  
  lVar2 = sqlite3_uri_parameter();
  bVar3 = param_3 != 0;
  if (lVar2 != 0) {
    cVar1 = getSafetyLevel(lVar2,1,bVar3);
    bVar3 = cVar1 != '\0';
  }
  return bVar3;
}

