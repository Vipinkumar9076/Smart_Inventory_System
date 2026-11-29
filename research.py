import math
import numpy as np
from forecasting import predict


def simulate(y, initial, reorder, lead=7, cost=1.0):
    y=np.asarray(y,dtype=float)
    if len(y)<40 or not np.isfinite(y).all() or (y<0).any():
        raise ValueError('At least 40 consecutive valid daily records are required.')
    a,b=int(len(y)*.6),int(len(y)*.8)
    scores=[]
    for name in ['Moving Average','Linear Regression','Random Forest','XGBoost','ARIMA']:
        try: scores.append((float(np.abs(predict(name,y[:a],b-a)-y[a:b]).mean()),name))
        except Exception: pass
    if not scores: raise ValueError('No model available.')
    model=min(scores)[1]
    results=[]
    for policy in ['Traditional','Forecast-based']:
        stock=initial; orders={}; purchased=served=stockouts=0; levels=[]
        for t in range(b,len(y)):
            stock+=orders.pop(t,0)
            sold=min(stock,int(y[t])); stock-=sold; served+=sold
            stockouts+=int(sold<y[t]); levels.append(stock)
            position=stock+sum(orders.values())
            if policy=='Traditional':
                threshold=reorder; target=reorder+max(1,reorder)
            else:
                history=y[:t+1]
                try: forecast=predict(model,history,lead+1)
                except Exception: raise ValueError('Selected model failed during simulation; no comparison produced.')
                safety=math.ceil(1.65*np.std(history[-30:],ddof=1)*math.sqrt(lead))
                threshold=math.ceil(sum(forecast[:lead]))+safety
                target=math.ceil(sum(forecast))+safety
            if position<=threshold:
                qty=max(0,target-position)
                if qty: orders[t+lead]=orders.get(t+lead,0)+qty; purchased+=qty
        demand=float(y[b:].sum())
        results.append(dict(policy=policy,stockouts=stockouts,average=round(float(np.mean(levels)),2),holding=round(sum(levels)*cost,2),fill=round(100*served/demand,2) if demand else None,purchased=purchased,levels=levels,pending=sum(orders.values())))
    return dict(model=model,rows=results,days=len(y)-b,demand=int(y[b:].sum()),initial=initial,reorder=reorder,lead=lead,cost=cost)
