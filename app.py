from flask import Flask, render_template, request, redirect
from model import predict_url
from pymongo import MongoClient
from bson.objectid import ObjectId
from datetime import datetime

app = Flask(__name__)

# MongoDB Connection
client = MongoClient('mongodb://localhost:27017/')
db = client['phishing_db']
collection = db['history']


# HOME PAGE
@app.route('/')
def home():
    return render_template('index.html')


# CHECK URL
@app.route('/check', methods=['POST'])
def check():

    url = request.form['url']

    prediction = predict_url(url)

    result = prediction[0]
    status = prediction[1]
    score = prediction[2]
    reasons = prediction[3] if len(prediction) > 3 else []

    collection.insert_one({
        'url': url,
        'result': result,
        'status': status,
        'score': score,
        'reasons': reasons,
        'date': datetime.now().strftime("%d-%m-%Y %H:%M")
    })

    return render_template(
        'result.html',
        url=url,
        result=result,
        status=status,
        score=score,
        reasons=reasons
    )


# ABOUT
@app.route('/about')
def about():
    return render_template('about.html')


# SAFETY TIPS
@app.route('/tips')
def tips():
    return render_template('tips.html')


# HISTORY
@app.route('/history')
def show_history():

    history = list(collection.find())

    total_checked = len(history)

    safe_urls = len([
        x for x in history
        if x['status'] == 'success'
    ])

    phishing_urls = len([
        x for x in history
        if x['status'] == 'danger'
    ])

    return render_template(
        'history.html',
        history=history,
        total_checked=total_checked,
        safe_urls=safe_urls,
        phishing_urls=phishing_urls
    )


# DELETE SINGLE HISTORY
@app.route('/delete/<id>')
def delete_history(id):

    collection.delete_one({
        '_id': ObjectId(id)
    })

    return redirect('/history')


# CLEAR ALL HISTORY
@app.route('/clear')
def clear_history():

    collection.delete_many({})

    return redirect('/history')


# CONTACT
@app.route('/contact', methods=['GET', 'POST'])
def contact():

    message_sent = False

    if request.method == 'POST':
        message_sent = True

    return render_template(
        'contact.html',
        message_sent=message_sent
    )


# HELP
@app.route('/help')
def help_page():
    return render_template('help.html')


# RUN SERVER
if __name__ == '__main__':
    app.run(debug=True)