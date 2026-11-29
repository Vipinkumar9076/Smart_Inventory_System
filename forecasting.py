import math
import numpy as np
import pandas as pd
from sklearn.linear_model import LinearRegression
from sklearn.ensemble import RandomForestRegressor
from sklearn.metrics import r2_score


def predict(name, y, h):
    y = np.asarray(y, dtype=float)
    if name == 'Moving Average':
        out = np.repeat(y[-7:].mean(), h)
    elif name == 'ARIMA':
        from statsmodels.tsa.arima.model import ARIMA
        out = ARIMA(y, order=(1, 1, 1)).fit().forecast(h)
    else:
        def features(t, history):
            return [t, t % 7, *history[-3:], np.mean(history[-7:])]
        X = [features(t, y[:t]) for t in range(7, len(y))]
        if name == 'Linear Regression':
            model = LinearRegression()
        elif name == 'Random Forest':
            model = RandomForestRegressor(n_estimators=60, max_depth=5, random_state=42, n_jobs=1)
        else:
            from xgboost import XGBRegressor
            model = XGBRegressor(n_estimators=60, max_depth=3, learning_rate=.08, random_state=42, n_jobs=1)
        model.fit(X, y[7:])
        history = list(y)
        out = []
        for t in range(len(y), len(y)+h):
            v = max(0., float(model.predict([features(t, history)])[0]))
            out.append(v)
            history.append(v)
    out = np.maximum(np.asarray(out, dtype=float), 0)
    if not np.isfinite(out).all():
        raise ValueError('Non-finite forecast')
    return out


def metrics(y, p):
    e = p-y
    denom = np.abs(y).sum()
    return dict(mae=round(float(np.abs(e).mean()), 4), rmse=round(float(np.sqrt(np.mean(e**2))), 4), wape=round(float(100*np.abs(e).sum()/denom), 2) if denom else None, bias=round(float(e.mean()), 4), r2_score=round(float(r2_score(y,p)), 4) if len(y)>1 and np.ptp(y)>0 else None)


def generate_forecast(sales_data, forecast_days=7):
    df = pd.DataFrame(sales_data)
    if df.empty: return None
    df['sales_date'] = pd.to_datetime(df['sales_date']).dt.normalize()
    df['units_sold'] = pd.to_numeric(df['units_sold'])
    df = df.groupby('sales_date', as_index=False)['units_sold'].sum().sort_values('sales_date')
    y = df.units_sold.to_numpy(dtype=float)
    if len(y)<14 or not np.isfinite(y).all() or (y<0).any(): return None
    # Missing dates are unknown, not zero demand. Use latest contiguous daily segment.
    gaps = np.flatnonzero(df.sales_date.diff().dt.days.fillna(1).to_numpy()!=1)
    if len(gaps): df = df.iloc[gaps[-1]:]; y = df.units_sold.to_numpy(dtype=float)
    if len(y)<14: return None
    a,b = int(len(y)*.6), int(len(y)*.8)
    rows=[]; candidates=[]
    for name in ['Moving Average','Linear Regression','Random Forest','XGBoost','ARIMA']:
        try:
            p = predict(name,y[:a],b-a)
            score = float(np.abs(p-y[a:b]).mean())
            rows.append(dict(name=name, **metrics(y[a:b],p), status='OK'))
            candidates.append((score,name))
        except Exception:
            rows.append(dict(name=name,status='Unavailable'))
    # Select using validation only; test is never used to rank models.
    for _,name in sorted(candidates):
        try:
            test = predict(name,y[:b],len(y)-b)
            future = predict(name,y,forecast_days)
            break
        except Exception:
            continue
    else: return None
    total = math.ceil(float(future.sum()))
    dates = df.sales_date.dt.strftime('%Y-%m-%d').tolist()
    return dict(historical_dates=dates,historical_sales=y.tolist(),forecast_dates=pd.date_range(df.sales_date.iloc[-1]+pd.Timedelta(days=1),periods=forecast_days).strftime('%Y-%m-%d').tolist(),predicted_sales=np.round(future,2).tolist(),total_demand=total,average_daily_demand=round(float(future.mean()),2),training_records=len(y),algorithm=name,comparison=rows,test_predictions=[None]*b+np.round(test,2).tolist(),**metrics(y[b:],test))
